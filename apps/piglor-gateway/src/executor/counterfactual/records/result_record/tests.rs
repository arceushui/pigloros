use super::*;

const CLAIM: &str = "01JFKKKKKKKKKKKKKKKKKKKKKK";
const TARGET: &str = "01JFNNNNNNNNNNNNNNNNNNNNNN";
const V1_PLAIN: &str = concat!(
    "8d64454e523101781a30314a464b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b66737472696374f466",
    "616273656e74f6f680808268636f6d706c657465f6828a006462617365686f7264696e617279f5f60100f4f4",
    "808a0165776f7273746b616476657273617269616cf5f60100f4f480828d0000007570726f66696c652d7265",
    "636f6d7075746174696f6ef468636f6d706c6574650ff6f67840623262326232623262326232623262326232",
    "6232623262326232623262326232623262326232623262326232623262326232623262326232623262326232",
    "623280f6808d0101007570726f66696c652d7265636f6d7075746174696f6ef468636f6d706c6574650ff6f6",
    "7840623362336233623362336233623362336233623362336233623362336233623362336233623362336233",
    "6233623362336233623362336233623362336233623380f680"
);
const V2_MEASURED: &str = concat!(
    "8d64454e523101781a30314a464b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b66737472696374f466",
    "616273656e74f6f68081856d776f726c642e626f64792e7631500193eb5ad6b5ad6b5ad6b5ad6b5ad6b56570",
    "6f735f786a6d6963726f6d65747265706d6561737572652d6d6963726f2d76318268636f6d706c657465f682",
    "8a006462617365686f7264696e617279f5f60100f4f481850068636f6d7075746564f4818566737472696374",
    "f601820000883a0016e35f3a0016e35f3a0016e35f3a0016e35f3a0016e35f3a0016e35f3a0016e35f3a0016",
    "e35f808a0165776f7273746b616476657273617269616cf5f60100f4f481850068636f6d7075746564f48185",
    "66737472696374f601820000881a001e84801a001e84801a001e84801a001e84801a001e84801a001e84801a",
    "001e84801a001e848080828d0000007570726f66696c652d7265636f6d7075746174696f6ef468636f6d706c",
    "6574650ff6f67840623262326232623262326232623262326232623262326232623262326232623262326232",
    "6232623262326232623262326232623262326232623262326232623280f681833a0016e35f15f58d01010075",
    "70726f66696c652d7265636f6d7075746174696f6ef468636f6d706c6574650ff6f678406233623362336233",
    "6233623362336233623362336233623362336233623362336233623362336233623362336233623362336233",
    "62336233623362336233623380f681831a001e848016f5"
);
const V2_DIGEST: &str = "96fa8bf7eb974e90818b06c01be6532dd01f271ff84fa5b99f624cc4565d8f68";
const V3_FAILED_MEMBER: &str = concat!(
    "8d64454e523101781a30314a464b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b66737472696374f466",
    "616273656e74f6f68081856d776f726c642e626f64792e7631500193eb5ad6b5ad6b5ad6b5ad6b5ad6b56570",
    "6f735f786a6d6963726f6d65747265706d6561737572652d6d6963726f2d76318268636f6d706c657465f682",
    "8a006462617365686f7264696e617279f5f60100f4f481850068636f6d7075746564f4818566737472696374",
    "f601820000883a0016e35f3a0016e35f3a0016e35f3a0016e35f3a0016e35f3a0016e35f3a0016e35f3a0016",
    "e35f808a0165776f7273746b616476657273617269616cf5f60001f4f481850074696e73756666696369656e",
    "742d6d656d62657273f48080828d0000007570726f66696c652d7265636f6d7075746174696f6ef468636f6d",
    "706c6574650ff6f6784062326232623262326232623262326232623262326232623262326232623262326232",
    "62326232623262326232623262326232623262326232623262326232623280f681833a0016e35f15f58d0101",
    "007570726f66696c652d7265636f6d7075746174696f6ef4666661696c6564f682677265766f6b6564f4f6f6",
    "80f680"
);
const V4_DISCLOSED: &str = concat!(
    "8d64454e443101781a30314a464b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b66737472696374f466",
    "616273656e74f6f68081856d776f726c642e626f64792e7631500193eb5ad6b5ad6b5ad6b5ad6b5ad6b56570",
    "6f735f786a6d6963726f6d65747265706d6561737572652d6d6963726f2d76318268636f6d706c657465f682",
    "8a006462617365686f7264696e617279f5f60100f4f481850068636f6d7075746564f4818566737472696374",
    "f601820000883a0016e35f3a0016e35f3a0016e35f3a0016e35f3a0016e35f3a0016e35f3a0016e35f3a0016",
    "e35f808a0165776f7273746b616476657273617269616cf5f60100f4f481850068636f6d7075746564f48185",
    "66737472696374f601820000881a001e84801a001e84801a001e84801a001e84801a001e84801a001e84801a",
    "001e84801a001e848080828c0000007570726f66696c652d7265636f6d7075746174696f6ef468636f6d706c",
    "6574650ff6f680f681833a0016e35f15f58c0101007570726f66696c652d7265636f6d7075746174696f6ef4",
    "68636f6d706c6574650ff6f680f681831a001e848016f5"
);

fn ulid(text: &str) -> Ulid {
    Ulid::from_string(text).unwrap_or_default()
}

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .filter_map(|pair| std::str::from_utf8(pair).ok())
        .filter_map(|pair| u8::from_str_radix(pair, 16).ok())
        .collect()
}

fn edited<T>(mut value: T, edit: impl FnOnce(&mut T)) -> T {
    edit(&mut value);
    value
}

fn measure() -> ResultMeasureV1 {
    ResultMeasureV1 {
        state_schema_id: "world.body.v1".to_owned(),
        entity_id: ulid(TARGET),
        field: "pos_x".to_owned(),
        unit: "micrometre".to_owned(),
        conversion: "measure-micro-v1".to_owned(),
    }
}

/// The measure block of a condition with the one value `value`, if measured.
fn computed(measured: bool, value: i64) -> Vec<ConditionMeasureV1> {
    let block = DistributionV1 {
        label: ReplayTierV1::Strict,
        model_set: None,
        count: 1,
        excluded: ExcludedV1::default(),
        stats: Some(StatsV1 {
            min: value,
            max: value,
            sum: value,
            quantiles: [value; 5],
        }),
    };
    let measure = ConditionMeasureV1 {
        measure_index: 0,
        status: MeasureStatusV1::Computed,
        exclusion_rate_differs_from_control: false,
        distributions: vec![block],
        paired: Vec::new(),
    };
    measured.then_some(measure).into_iter().collect()
}

fn condition(index: u8, label: &str, kind: ConditionV1, value: i64) -> ResultConditionV1 {
    ResultConditionV1 {
        condition_index: index,
        label: label.to_owned(),
        condition: kind,
        common_random_numbers: true,
        provider_change: None,
        complete_members: 1,
        excluded_members: 0,
        exclusion_rate_differs_from_control: false,
        mixed_models: false,
        measures: computed(true, value),
    }
}

fn member(index: u8, value: i64, seq: u64, cfr1: u8) -> ResultMemberV1 {
    ResultMemberV1 {
        ordinal: index,
        condition_index: index,
        replicate_index: 0,
        counterfactual_claim: CounterfactualClaimV1::ProfileRecomputation,
        control_check: false,
        state: MemberStateV1::Complete,
        reached_tick: Some(15),
        failure: None,
        stop_reason: None,
        cfr1_digest: Some([cfr1; 32]),
        model_set: Vec::new(),
        horizon_bound_ticks: None,
        values: vec![MeasureValueV1::Observed {
            value_micro: value,
            observed_seq: seq,
            observed_in_horizon_tick: true,
        }],
    }
}

/// The launch result of two completed members with one measure.
fn measured() -> EnsembleResultRecordV1 {
    EnsembleResultRecordV1 {
        claim_event_id: ulid(CLAIM),
        tier: ReplayTierV1::Strict,
        control_check_recorded: false,
        people_after_cut: PeopleAfterCutV1::Absent,
        people_withheld: None,
        control_check: None,
        served_models: Vec::new(),
        measures: vec![measure()],
        measures_outcome: MeasuresOutcomeV1::Complete,
        conditions: vec![
            condition(0, "base", ConditionV1::Ordinary, -1_500_000),
            condition(1, "worst", ConditionV1::Adversarial, 2_000_000),
        ],
        members: vec![
            member(0, -1_500_000, 21, 0xb2),
            member(1, 2_000_000, 22, 0xb3),
        ],
    }
}

fn plain() -> EnsembleResultRecordV1 {
    edited(measured(), |record| {
        record.measures.clear();
        for condition in &mut record.conditions {
            condition.measures.clear();
        }
        for member in &mut record.members {
            member.values.clear();
        }
    })
}

fn failed_member() -> EnsembleResultRecordV1 {
    edited(measured(), |record| {
        let condition = &mut record.conditions[1];
        condition.complete_members = 0;
        condition.excluded_members = 1;
        condition.measures = vec![ConditionMeasureV1 {
            measure_index: 0,
            status: MeasureStatusV1::InsufficientMembers,
            exclusion_rate_differs_from_control: false,
            distributions: Vec::new(),
            paired: Vec::new(),
        }];
        let member = &mut record.members[1];
        member.state = MemberStateV1::Failed;
        member.reached_tick = None;
        member.failure = Some(FailureV1 {
            code: "revoked".to_owned(),
            retryable: false,
        });
        member.cfr1_digest = None;
        member.values.clear();
    })
}

/// A record that uses every item a later tier fills.
fn every_item() -> EnsembleResultRecordV1 {
    let excluded = ExcludedV1 {
        out_of_range: 1,
        entity_absent: 2,
    };
    edited(measured(), |record| {
        record.tier = ReplayTierV1::Recorded;
        record.control_check_recorded = true;
        record.people_after_cut = PeopleAfterCutV1::HeldFixed;
        record.people_withheld = Some(PeopleWithheldV1 {
            count: 2,
            from_tick: 3,
        });
        record.control_check = Some(ControlCheckV1 {
            through_tick: 9,
            outcomes: vec![("society.group".to_owned(), 4)],
            first_non_hit: Some(NonHitV1 {
                slot: "slot".to_owned(),
                section: Some("social".to_owned()),
            }),
            tainted_residents: 1,
        });
        record.served_models = vec!["a".to_owned(), "b".to_owned()];
        record.conditions[0].provider_change = Some("changed".to_owned());
        record.conditions[0].mixed_models = true;
        let blocks = &mut record.conditions[0].measures[0];
        blocks.distributions[0].model_set = Some(vec![0, 1]);
        blocks.distributions[0].excluded = excluded;
        blocks.distributions.push(DistributionV1 {
            count: 0,
            stats: None,
            ..blocks.distributions[0].clone()
        });
        blocks.paired = vec![PairedV1 {
            label: ReplayTierV1::Recorded,
            model_sets: Some((vec![0], vec![1])),
            differences: vec![(0, -5), (1, 7)],
            count: 2,
            excluded,
            stats: Some(StatsV1 {
                min: -5,
                max: 7,
                sum: 2,
                quantiles: [-5, -5, -5, 7, 7],
            }),
        }];
        let member = &mut record.members[0];
        member.counterfactual_claim = CounterfactualClaimV1::RecordedCounterfactual;
        member.control_check = true;
        member.model_set = vec![1];
        member.horizon_bound_ticks = Some(8);
        member.stop_reason = Some(StopReasonV1::ParticipantIsPerson);
        member.values = vec![MeasureValueV1::Unavailable(UnavailableV1::EntityAbsent)];
    })
}

fn round_trips(record: &EnsembleResultRecordV1) -> bool {
    record
        .to_payload()
        .and_then(|bytes| EnsembleResultRecordV1::from_payload(&bytes))
        .as_ref()
        == Ok(record)
}

#[test]
fn every_result_name_is_its_served_text() {
    use MeasureStatusV1::{Computed, InsufficientMembers};
    use StopReasonV1::{ParticipantIsPerson, PopulationMemberIsPerson};
    assert_eq!(
        [Computed, InsufficientMembers].map(MeasureStatusV1::as_str),
        ["computed", "insufficient-members"]
    );
    assert_eq!(
        [UnavailableV1::OutOfRange, UnavailableV1::EntityAbsent].map(UnavailableV1::as_str),
        ["out-of-range", "entity-absent"]
    );
    assert_eq!(
        [PopulationMemberIsPerson, ParticipantIsPerson].map(StopReasonV1::as_str),
        ["population-member-is-person", "participant-is-person"]
    );
    assert_eq!(
        [ReplayTierV1::Strict, ReplayTierV1::Recorded].map(ReplayTierV1::as_str),
        ["strict", "recorded"]
    );
    assert_eq!(
        [PeopleAfterCutV1::Absent, PeopleAfterCutV1::HeldFixed].map(PeopleAfterCutV1::as_str),
        ["absent", "held-fixed"]
    );
    assert_eq!(
        [
            CounterfactualClaimV1::ProfileRecomputation,
            CounterfactualClaimV1::RecordedCounterfactual,
        ]
        .map(CounterfactualClaimV1::as_str),
        ["profile-recomputation", "recorded-counterfactual"]
    );
}

#[test]
fn the_launch_results_match_their_vectors() {
    for (record, vector) in [
        (plain(), V1_PLAIN),
        (measured(), V2_MEASURED),
        (failed_member(), V3_FAILED_MEMBER),
    ] {
        assert_eq!(record.to_payload(), Ok(unhex(vector)));
        assert_eq!(
            EnsembleResultRecordV1::from_payload(&unhex(vector)),
            Ok(record)
        );
    }
    assert_eq!(measured().digest().to_vec(), unhex(V2_DIGEST));
}

#[test]
fn the_disclosed_record_leaves_out_every_result_digest() {
    assert_eq!(measured().disclosed_bytes(), unhex(V4_DISCLOSED));
    let other = edited(measured(), |record| {
        record.members[0].cfr1_digest = Some([0x99; 32]);
    });
    assert_eq!(other.disclosed_bytes(), measured().disclosed_bytes());
}

#[test]
fn every_item_round_trips() {
    assert!(round_trips(&every_item()));
    let failed = edited(plain(), |record| {
        record.measures = vec![measure()];
        record.measures_outcome = MeasuresOutcomeV1::Failed("input-deleted".to_owned());
    });
    assert!(round_trips(&failed));
}

#[test]
fn items_that_disagree_are_refused() {
    let edits: [fn(&mut EnsembleResultRecordV1); 10] = [
        |record| record.people_after_cut = PeopleAfterCutV1::HeldFixed,
        |record| {
            record.people_withheld = Some(PeopleWithheldV1 {
                count: 1,
                from_tick: 1,
            });
        },
        |record| record.served_models = vec!["b".to_owned(), "a".to_owned()],
        |record| record.served_models = vec!["a".to_owned(), "a".to_owned()],
        |record| record.members[0].values.clear(),
        |record| record.measures_outcome = MeasuresOutcomeV1::Failed("x".to_owned()),
        |record| record.members[0].state = MemberStateV1::Failed,
        |record| record.members[0].model_set = vec![1, 1],
        |record| record.conditions[0].measures[0].distributions[0].count = 0,
        |record| record.conditions[0].measures[0].distributions[0].stats = None,
    ];
    for edit in edits {
        assert!(!round_trips(&edited(measured(), edit)));
    }
}

#[test]
fn an_index_reaches_the_last_member_and_no_further() {
    let edits: [fn(&mut EnsembleResultRecordV1, u8); 2] = [
        |record, index| record.members[0].condition_index = index,
        |record, index| record.members[0].replicate_index = index,
    ];
    for edit in edits {
        let last = edited(measured(), |record| edit(record, MAX_MEMBERS - 1));
        assert!(round_trips(&last));
        let past = edited(measured(), |record| edit(record, MAX_MEMBERS));
        assert!(!round_trips(&past));
    }
}

#[test]
fn the_largest_result_fits_the_record_bound() {
    let models: Vec<String> = (0..256).map(|index| format!("{index:0>128}")).collect();
    let stats = Some(StatsV1 {
        min: -(1 << 49),
        max: 1 << 49,
        sum: 1 << 52,
        quantiles: [1 << 49; 5],
    });
    let excluded = ExcludedV1 {
        out_of_range: 16,
        entity_absent: 16,
    };
    let label = "l".repeat(128);
    let key = "k".repeat(64);
    let wide_measure = ResultMeasureV1 {
        state_schema_id: key.clone(),
        field: key,
        ..measure()
    };
    let block = DistributionV1 {
        label: ReplayTierV1::Recorded,
        model_set: Some((240..=255).collect()),
        count: 16,
        excluded,
        stats,
    };
    let pair = PairedV1 {
        label: ReplayTierV1::Recorded,
        model_sets: Some(((240..=255).collect(), (240..=255).collect())),
        differences: (0..8).map(|index| (index, 1 << 52)).collect(),
        count: 8,
        excluded,
        stats,
    };
    // Two conditions of eight members each, with every block they can have.
    let wide_condition = |paired: Vec<PairedV1>| {
        let blocks = ConditionMeasureV1 {
            measure_index: 15,
            status: MeasureStatusV1::InsufficientMembers,
            exclusion_rate_differs_from_control: true,
            distributions: vec![block.clone(); 18],
            paired,
        };
        ResultConditionV1 {
            label: label.clone(),
            provider_change: Some(label.clone()),
            complete_members: 8,
            excluded_members: 8,
            measures: vec![blocks; 16],
            ..condition(0, "base", ConditionV1::Adversarial, 0)
        }
    };
    let value = MeasureValueV1::Observed {
        value_micro: -(1 << 49),
        observed_seq: (1 << 53) - 1,
        observed_in_horizon_tick: false,
    };
    let wide_member = ResultMemberV1 {
        model_set: (240..=255).collect(),
        values: vec![value; 16],
        ..member(0, 0, 0, 0xb2)
    };
    let widest = edited(measured(), |record| {
        record.served_models = models;
        record.measures = vec![wide_measure; 16];
        record.conditions = vec![wide_condition(Vec::new()), wide_condition(vec![pair; 18])];
        record.members = vec![wide_member; 16];
    });
    let length = widest.to_payload().map(|bytes| bytes.len());
    assert!(length.is_ok_and(|length| (150_000..=262_144).contains(&length)));
}
