//! The resident room rules and the bounds room admission checks.

use pos_plugin_agent::resident::rules::{CatalogueSizeV1, ResidentAdmissionError, ResidentRulesV1};
use std::collections::BTreeMap;

type Admitted = Result<Option<ResidentRulesV1>, ResidentAdmissionError>;

const NEEDED: [(&str, i64); 3] = [
    ("resident_tier_max", 4),
    ("resident_commit_distance", 1),
    ("resident_forwarded_inputs_max", 8),
];

fn counts(changes: &[(&str, i64)]) -> BTreeMap<String, i64> {
    NEEDED
        .iter()
        .chain(changes)
        .map(|&(name, count)| (format!("agent.{name}"), count * 1_000_000))
        .collect()
}

fn admit(changes: &[(&str, i64)]) -> Admitted {
    ResidentRulesV1::admit("agent", &counts(changes), 2)
}

const DEFAULTS: ResidentRulesV1 = ResidentRulesV1 {
    commit_distance: 1,
    act_window: 4,
    memory_max_entries: 64,
    goals_max: 3,
    relationships_max: 32,
    target_acts_max: 3,
    target_window: 60,
    goodbye_ticks: 10,
    quiet_ticks: 10,
    fade_ticks: 100,
};

#[test]
fn a_rule_that_is_absent_takes_its_default() {
    assert_eq!(admit(&[]), Ok(Some(DEFAULTS)));
}

#[test]
fn every_rule_is_read_at_its_largest_value() {
    let admitted = admit(&[
        ("resident_commit_distance", 8),
        ("resident_render_delay", 8),
        ("resident_requests_per_tick", 4),
        ("resident_state_events_per_cut", 1),
        ("resident_reorder_window", 4),
        ("resident_free_text", 1),
        ("resident_adult_only", 1),
        ("resident_speech_length_cap", 280),
        ("resident_speech_retention_days", 30),
        ("resident_forwarded_inputs_max", 3837),
        ("resident_act_window", 16),
        ("resident_memory_max_entries", 256),
        ("resident_goals_max", 8),
        ("resident_relationships_max", 128),
        ("resident_target_acts_max", 16),
        ("resident_target_window", 256),
        ("resident_goodbye_ticks", 256),
        ("resident_quiet_ticks", 256),
        ("resident_fade_ticks", 1_000_000),
    ]);
    assert_eq!(
        admitted,
        Ok(Some(ResidentRulesV1 {
            commit_distance: 8,
            act_window: 16,
            memory_max_entries: 256,
            goals_max: 8,
            relationships_max: 128,
            target_acts_max: 16,
            target_window: 256,
            goodbye_ticks: 256,
            quiet_ticks: 256,
            fade_ticks: 1_000_000,
        }))
    );
}

#[test]
fn a_value_outside_its_range_is_refused() {
    for (name, count) in [
        ("resident_commit_distance", 0),
        ("resident_commit_distance", 9),
        ("resident_render_delay", 0),
        ("resident_render_delay", 9),
        ("resident_requests_per_tick", 0),
        ("resident_requests_per_tick", 5),
        ("resident_state_events_per_cut", 0),
        ("resident_state_events_per_cut", 2),
        ("resident_reorder_window", 5),
        ("resident_free_text", 2),
        ("resident_adult_only", 2),
        ("resident_forwarded_inputs_max", 3838),
        ("resident_act_window", 0),
        ("resident_act_window", 17),
        ("resident_memory_max_entries", 257),
        ("resident_goals_max", 9),
        ("resident_relationships_max", 129),
        ("resident_target_acts_max", 17),
        ("resident_target_window", 0),
        ("resident_target_window", 257),
        ("resident_goodbye_ticks", 257),
        ("resident_quiet_ticks", 0),
        ("resident_quiet_ticks", 257),
        ("resident_fade_ticks", 1_000_001),
        ("resident_tier_max", -1),
        ("resident_speech_length_cap", -1),
        ("resident_speech_retention_days", -1),
    ] {
        assert_eq!(
            admit(&[(name, count)]),
            Err(ResidentAdmissionError::RuleRange),
            "{name} {count}"
        );
    }
}

#[test]
fn a_count_is_written_in_whole_millionths() {
    for value in [1_500_000, -500_000] {
        let mut values = counts(&[]);
        values.insert("agent.resident_goals_max".to_owned(), value);
        assert_eq!(
            ResidentRulesV1::admit("agent", &values, 2),
            Err(ResidentAdmissionError::RuleRange)
        );
    }
}

#[test]
fn the_rules_are_named_under_the_plugins_id() {
    assert_eq!(ResidentRulesV1::admit("other", &counts(&[]), 2), Ok(None));
    assert_eq!(admit(&[("resident_tier_max", 0)]), Ok(None));
    assert_eq!(
        admit(&[("resident_tier_max", 0), ("resident_commit_distance", 9)]),
        Err(ResidentAdmissionError::RuleRange)
    );
}

#[test]
fn a_room_with_residents_needs_its_delay_and_its_input_bound() {
    for absent in ["resident_commit_distance", "resident_forwarded_inputs_max"] {
        let mut values = counts(&[]);
        values.remove(&format!("agent.{absent}"));
        assert_eq!(
            ResidentRulesV1::admit("agent", &values, 2),
            Err(ResidentAdmissionError::RuleMissing),
            "{absent}"
        );
    }
}

#[test]
fn the_residents_fit_the_tier_and_the_input_bound() {
    assert!(admit(&[("resident_forwarded_inputs_max", 2)]).is_ok());
    assert_eq!(
        admit(&[("resident_forwarded_inputs_max", 1)]),
        Err(ResidentAdmissionError::RuleRange)
    );
    assert!(admit(&[("resident_tier_max", 2)]).is_ok());
    assert_eq!(
        admit(&[("resident_tier_max", 1)]),
        Err(ResidentAdmissionError::TierExceeded)
    );
}

#[test]
fn free_text_needs_its_delay_and_retention_in_a_room_for_adults() {
    let on = [
        ("resident_free_text", 1),
        ("resident_render_delay", 1),
        ("resident_speech_retention_days", 0),
        ("resident_adult_only", 1),
    ];
    assert_eq!(admit(&on), Ok(Some(DEFAULTS)));
    for absent in ["resident_render_delay", "resident_speech_retention_days"] {
        let given: Vec<_> = on.into_iter().filter(|(name, _)| *name != absent).collect();
        assert_eq!(
            admit(&given),
            Err(ResidentAdmissionError::RuleMissing),
            "{absent}"
        );
    }
    for changed in [&on[..3], &[on[0], on[1], on[2], ("resident_adult_only", 0)]] {
        assert_eq!(admit(changed), Err(ResidentAdmissionError::RuleRange));
    }
    assert_eq!(admit(&[("resident_free_text", 0)]), Ok(Some(DEFAULTS)));
    // A room without residents says nothing in free text.
    assert_eq!(
        admit(&[("resident_tier_max", 0), ("resident_free_text", 1)]),
        Ok(None)
    );
}

#[test]
fn a_refusal_reads_as_its_reason_code() {
    let codes = [
        ResidentAdmissionError::RuleMissing,
        ResidentAdmissionError::RuleRange,
        ResidentAdmissionError::TierExceeded,
        ResidentAdmissionError::CatalogueTooLarge,
        ResidentAdmissionError::DocumentInvalid,
        ResidentAdmissionError::DocumentMissing,
    ]
    .map(|reason| reason.to_string());
    assert_eq!(
        codes,
        [
            "resident-rule-missing",
            "resident-rule-range",
            "resident-tier-exceeded",
            "catalogue-too-large",
            "room-document-invalid",
            "room-document-missing"
        ]
    );
}

const fn size(
    participants: usize,
    targets: usize,
    societies: usize,
    topics: usize,
) -> CatalogueSizeV1 {
    CatalogueSizeV1 {
        participants,
        targets,
        societies,
        topics,
    }
}

const TOO_LARGE: Result<(), ResidentAdmissionError> =
    Err(ResidentAdmissionError::CatalogueTooLarge);

#[test]
fn the_parts_never_dropped_must_fit_one_record() {
    let mut rules = DEFAULTS;
    rules.relationships_max = 20;
    assert_eq!(rules.fixed_content_bytes(size(22, 20, 1, 10)), 32_560);
    assert_eq!(rules.admit_catalogue(size(22, 20, 1, 10)), Ok(()));
    rules.relationships_max = 32;
    assert_eq!(rules.admit_catalogue(size(21, 19, 1, 34)), Ok(()));
    assert_eq!(rules.admit_catalogue(size(21, 19, 1, 35)), TOO_LARGE);
    assert_eq!(rules.admit_catalogue(size(usize::MAX, 1, 1, 1)), TOO_LARGE);
    assert_eq!(rules.admit_catalogue(size(1, 1, usize::MAX, 1)), TOO_LARGE);
}

#[test]
fn no_step_offers_more_than_256_entries() {
    assert_eq!(DEFAULTS.admit_catalogue(size(257, 256, 0, 0)), Ok(()));
    assert_eq!(DEFAULTS.admit_catalogue(size(258, 257, 0, 0)), TOO_LARGE);
    assert_eq!(DEFAULTS.admit_catalogue(size(1, 0, 0, 256)), Ok(()));
    assert_eq!(DEFAULTS.admit_catalogue(size(1, 0, 0, 257)), TOO_LARGE);
}
