//! The resident's step: the golden vectors and the cases the decision text
//! names, each with the exact state it must give.

include!("resident_support/shared.rs");
include!("resident_support/rooms.rs");

use pos_core::ids::EntityId;
use pos_plugin_agent::protocol::choice::SpeechKindV1;
use pos_plugin_agent::protocol::content::{
    ContentValueV1, GoalV1, MemoryEntryV1, ObservedItemV1, RelationshipV1,
};
use pos_plugin_agent::protocol::framing::state_digest;
use pos_plugin_agent::protocol::state::{
    MemoryKeyV1, ResidentStateEventV1, StateMemoryV1, StateRecordFieldsV1, StateRecordV1,
    StateRelationshipV1,
};
use pos_plugin_agent::protocol::AgentDecisionError;
use pos_plugin_agent::resident::act::{ResidentHistoryV1, SpeechActV1};
use pos_plugin_agent::resident::speech::resident_catalogue;
use pos_plugin_agent::resident::step::{faded, prompt_memory, prompt_state, resident_step};
use pos_plugin_agent::resident::ResidentRoomV1;
use SpeechKindV1::{Accept, Ask, Greet, Leave, Offer, Refuse, Tell};

fn r() -> EntityId {
    id(0x10)
}

fn a() -> EntityId {
    id(0xA0)
}

fn b() -> EntityId {
    id(0xB0)
}

fn golden(name: &str) -> String {
    let vectors: std::collections::BTreeMap<String, String> =
        serde_json::from_str(include_str!("vectors/resident/vectors.json")).test_ok();
    vectors.get(name).cloned().test_ok()
}

/// A room with the memory and goal rules, whose residents take no goals.
fn town() -> ResidentRoomV1 {
    let mut rules = rules();
    rules.goals_max = 0;
    let mut room = room(rules);
    room.memory_rules = memory_rules();
    room.goal_rules = goal_rules();
    room
}

const fn fields(resident: EntityId) -> StateRecordFieldsV1 {
    StateRecordFieldsV1 {
        resident,
        horizon: Some(0),
        memory: Vec::new(),
        goals: Vec::new(),
        relationships: Vec::new(),
    }
}

fn state(fields: StateRecordFieldsV1) -> StateRecordV1 {
    StateRecordV1::try_new(fields).test_ok()
}

/// A state observed up to Tick 3 that holds `held`.
fn holding(resident: EntityId, held: Vec<StateRelationshipV1>) -> StateRecordV1 {
    state(StateRecordFieldsV1 {
        horizon: Some(3),
        relationships: held,
        ..fields(resident)
    })
}

const fn held(
    entity: EntityId,
    familiarity: u16,
    trust: i16,
    affinity: i16,
    heard: u64,
    exchanged: Option<u64>,
) -> StateRelationshipV1 {
    StateRelationshipV1 {
        entity,
        familiarity,
        trust,
        affinity,
        heard,
        exchanged,
    }
}

fn step(
    room: &ResidentRoomV1,
    before: &StateRecordV1,
    tick: u64,
    acts: &[SpeechActV1],
) -> Option<ResidentStateEventV1> {
    let items = items_of(before.fields().resident, acts);
    resident_step(room, before, tick, &items).test_ok()
}

fn after(
    room: &ResidentRoomV1,
    before: &StateRecordV1,
    tick: u64,
    acts: &[SpeechActV1],
) -> StateRecordV1 {
    step(room, before, tick, acts)
        .test_ok()
        .apply(before)
        .test_ok()
}

/// What R holds of A and A of R once both have taken in `acts` at Tick 20.
fn views(acts: &[SpeechActV1]) -> [StateRelationshipV1; 2] {
    [r(), a()].map(|resident| {
        let next = after(&town(), &state(fields(resident)), 20, acts);
        next.fields().relationships.first().copied().test_ok()
    })
}

#[test]
fn the_first_step_has_golden_bytes() {
    let mut room = town();
    room.rules.goals_max = 2;
    let ask = [act(4, a(), r(), Ask, Some(2), None)];
    let empty = StateRecordV1::empty(r());
    let event = step(&room, &empty, 5, &ask).test_ok();
    assert_eq!(hex(&event.encode()), golden("first_event"));
    let next = event.apply(&empty).test_ok();
    assert_eq!(hex(&next.encode()), golden("first_state"));
    let digest = state_digest(&[0x0B; 32], blake3::hash(&next.encode()).as_bytes());
    assert_eq!(hex(&digest), golden("first_state_digest"));
    assert_eq!(next.fields().horizon, Some(4));
    assert_eq!(next.fields().memory.len(), 1);
    assert_eq!(next.fields().goals.len(), 2);
    assert_eq!(step(&room, &next, 6, &ask), None);
}

#[test]
fn an_event_of_the_steps_own_tick_is_seen_by_the_next_step_once() {
    let acts = [
        act(4, a(), r(), Ask, Some(1), None),
        act(5, a(), r(), Tell, Some(2), None),
    ];
    let start = holding(r(), Vec::new());
    let first = after(&town(), &start, 5, &acts);
    assert_eq!(first.fields().relationships, [held(a(), 10, 0, 0, 4, None)]);
    let second = after(&town(), &first, 6, &acts);
    assert_eq!(
        second.fields().relationships,
        [held(a(), 20, 0, 0, 5, None)]
    );
    assert_eq!(second.fields().horizon, Some(5));
}

#[test]
fn a_first_step_reads_no_more_than_the_act_window() {
    let old = [act(5, a(), r(), Ask, Some(1), None)];
    let empty = StateRecordV1::empty(r());
    assert_eq!(step(&town(), &empty, 10, &old), None);
    let recent = [act(6, a(), r(), Ask, Some(1), None)];
    let next = after(&town(), &empty, 10, &recent);
    assert_eq!(next.fields().relationships.len(), 1);
}

#[test]
fn a_first_step_takes_its_goals_and_tick_0_can_hold_no_event() {
    let mut room = town();
    room.rules.goals_max = 8;
    let empty = StateRecordV1::empty(r());
    let next = after(&room, &empty, 5, &[]);
    let goals = [1, 2, 3].map(|goal| GoalV1 { goal, progress: 0 });
    assert_eq!(next.fields().goals, goals);
    assert_eq!(step(&room, &next, 6, &[]), None);
    // Once observed, a resident that holds no goal takes none.
    assert_eq!(step(&room, &state(fields(r())), 6, &[]), None);
    assert_eq!(
        resident_step(&room, &empty, 0, &[]),
        Err(AgentDecisionError::InconsistentModelRecord)
    );
    assert_eq!(resident_step(&town(), &empty, 0, &[]), Ok(None));
}

#[test]
fn goals_advance_to_their_target_and_no_further() {
    let room = town();
    let start = state(StateRecordFieldsV1 {
        goals: [1, 2, 3].map(|goal| GoalV1 { goal, progress: 0 }).into(),
        ..fields(r())
    });
    let acts = [
        act(1, r(), a(), Greet, None, None),
        act(2, r(), a(), Greet, None, None),
        act(3, r(), a(), Greet, None, None),
        act(4, a(), r(), Ask, Some(2), None),
        act(5, a(), r(), Ask, Some(1), None),
    ];
    let mut items = items_of(r(), &acts);
    items.extend((1..4).map(|tick| ObservedItemV1::Fact {
        tick,
        entity: id(0xD0),
        kind: 2,
        value: ContentValueV1::Integer(1),
    }));
    let event = resident_step(&room, &start, 6, &items).test_ok().test_ok();
    let goals = [(1, 5), (2, 5), (3, 2)].map(|(goal, progress)| GoalV1 { goal, progress });
    assert_eq!(event.fields().set_goals, goals);
}

#[test]
fn the_same_thing_heard_again_is_remembered_harder() {
    let acts = [
        act(4, a(), r(), Ask, Some(2), None),
        act(20, a(), r(), Ask, Some(2), None),
    ];
    let first = after(&town(), &state(fields(r())), 5, &acts);
    let second = after(&town(), &first, 21, &acts);
    let entry = StateMemoryV1 {
        key: MemoryKeyV1 {
            kind: 1,
            values: vec![
                ContentValueV1::Entity(a()),
                ContentValueV1::Entity(r()),
                ContentValueV1::Code(2),
            ],
        },
        salience: 110,
        tick: 20,
    };
    assert_eq!(second.fields().memory, std::slice::from_ref(&entry));
    assert_eq!(
        prompt_memory(&second),
        [MemoryEntryV1 {
            kind: 1,
            values: entry.key.values,
            score: (110 << 32) + 20,
        }]
    );
}

#[test]
fn a_persons_act_or_fact_leaves_no_trace_but_the_horizon() {
    let mut room = town();
    room.persons = [a()].into();
    let mut items = items_of(r(), &[act(4, a(), r(), Ask, Some(1), None)]);
    items.push(ObservedItemV1::Fact {
        tick: 4,
        entity: a(),
        kind: 2,
        value: ContentValueV1::Integer(1),
    });
    let start = holding(r(), Vec::new());
    let event = resident_step(&room, &start, 5, &items).test_ok().test_ok();
    let next = event.apply(&start).test_ok();
    assert_eq!(
        next,
        state(StateRecordFieldsV1 {
            horizon: Some(4),
            ..fields(r())
        })
    );
}

#[test]
fn a_fact_about_the_resident_is_not_one_it_observes() {
    let start = state(fields(r()));
    let facts = [r(), id(0xD0)].map(|entity| ObservedItemV1::Fact {
        tick: 4,
        entity,
        kind: 2,
        value: ContentValueV1::Integer(-1),
    });
    let event = resident_step(&town(), &start, 5, &facts)
        .test_ok()
        .test_ok();
    let seen: Vec<_> = event
        .fields()
        .set_memory
        .iter()
        .map(|entry| entry.key.values.clone())
        .collect();
    assert_eq!(
        seen,
        [vec![
            ContentValueV1::Entity(id(0xD0)),
            ContentValueV1::Integer(-1)
        ]]
    );
}

#[test]
fn a_full_memory_takes_sixteen_new_keys_in_one_step() {
    let old = (0..64).map(|value| StateMemoryV1 {
        key: MemoryKeyV1 {
            kind: 9,
            values: vec![ContentValueV1::Integer(value)],
        },
        salience: 1,
        tick: 0,
    });
    let full = state(StateRecordFieldsV1 {
        memory: old.collect(),
        ..fields(r())
    });
    let facts: Vec<ObservedItemV1> = (0..20)
        .map(|value| ObservedItemV1::Fact {
            tick: 4,
            entity: id(0xD0),
            kind: 2,
            value: ContentValueV1::Integer(value),
        })
        .collect();
    let event = resident_step(&town(), &full, 5, &facts).test_ok().test_ok();
    // The scores tie, so the key digests choose which are kept and dropped.
    let taken = last_integers(event.fields().set_memory.iter().map(|entry| &entry.key));
    assert_eq!(
        taken,
        [0, 1, 2, 6, 7, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]
    );
    let dropped = last_integers(event.fields().removed_memory.iter());
    assert_eq!(
        dropped,
        [1, 3, 7, 11, 16, 17, 19, 20, 24, 27, 32, 38, 43, 47, 57, 58]
    );
    let next = event.apply(&full).test_ok();
    assert_eq!(next.fields().memory.len(), 64);
}

/// The integers that end `keys`, ascending.
fn last_integers<'a>(keys: impl Iterator<Item = &'a MemoryKeyV1>) -> Vec<i64> {
    let mut integers: Vec<i64> = keys
        .filter_map(|key| match key.values.last() {
            Some(&ContentValueV1::Integer(value)) => Some(value),
            _ => None,
        })
        .collect();
    integers.sort_unstable();
    integers
}

#[test]
fn salience_stops_at_its_cap() {
    let entry = StateMemoryV1 {
        key: MemoryKeyV1 {
            kind: 1,
            values: vec![
                ContentValueV1::Entity(a()),
                ContentValueV1::Entity(r()),
                ContentValueV1::Code(2),
            ],
        },
        salience: (1 << 30) - 5,
        tick: 0,
    };
    let start = state(StateRecordFieldsV1 {
        memory: vec![entry],
        ..fields(r())
    });
    let next = after(&town(), &start, 5, &[act(4, a(), r(), Ask, Some(2), None)]);
    let salience = next.fields().memory.first().map(|entry| entry.salience);
    assert_eq!(salience, Some(1 << 30));
}

#[test]
fn everyone_who_speaks_in_one_tick_is_known() {
    let acts: Vec<SpeechActV1> = (0x60..0x6C)
        .map(|start| act(4, id(start), r(), Ask, Some(1), None))
        .collect();
    let next = after(&town(), &state(fields(r())), 5, &acts);
    assert_eq!(next.fields().relationships.len(), 12);
}

#[test]
fn closeness_grows_only_once_the_other_answers() {
    let mut acts = vec![act(4, a(), r(), Ask, Some(1), None)];
    let unanswered = [held(a(), 10, 0, 0, 4, None), held(r(), 10, 0, 0, 4, None)];
    assert_eq!(views(&acts), unanswered);
    acts.push(act(6, r(), a(), Accept, Some(1), Some(4)));
    assert_eq!(
        views(&acts),
        [
            held(a(), 20, 25, 20, 6, Some(6)),
            held(r(), 20, 25, 20, 6, Some(6))
        ]
    );
}

#[test]
fn a_greeting_returned_brings_both_closer() {
    let acts = [
        act(4, a(), r(), Greet, None, None),
        act(6, r(), a(), Greet, None, Some(4)),
    ];
    assert_eq!(
        views(&acts),
        [
            held(a(), 20, 0, 10, 6, Some(6)),
            held(r(), 20, 0, 10, 6, Some(6))
        ]
    );
}

#[test]
fn speaking_back_once_answers_only_the_latest_thing_said() {
    let acts = [
        act(4, a(), r(), Tell, Some(1), None),
        act(5, a(), r(), Ask, Some(1), None),
        act(7, r(), a(), Tell, Some(1), None),
        act(8, r(), a(), Ask, Some(2), None),
    ];
    assert_eq!(
        views(&acts),
        [
            held(a(), 40, 5, 0, 8, Some(7)),
            held(r(), 40, 5, 0, 8, Some(7))
        ]
    );
}

#[test]
fn a_refused_question_changes_no_closeness() {
    let acts = [
        act(4, a(), r(), Ask, Some(1), None),
        act(6, r(), a(), Refuse, Some(1), Some(4)),
    ];
    assert_eq!(
        views(&acts),
        [held(a(), 20, 0, 0, 6, None), held(r(), 20, 0, 0, 6, None)]
    );
}

#[test]
fn only_the_one_turned_down_on_an_offer_cools() {
    let acts = [
        act(4, a(), r(), Offer, Some(1), None),
        act(6, r(), a(), Refuse, Some(1), Some(4)),
    ];
    assert_eq!(
        views(&acts),
        [
            held(a(), 20, 0, 0, 6, None),
            held(r(), 20, 0, -10, 6, Some(6))
        ]
    );
}

#[test]
fn an_offer_spoken_back_to_counts_and_a_later_no_still_cools() {
    let acts = [
        act(4, a(), r(), Offer, Some(1), None),
        act(6, r(), a(), Ask, Some(1), None),
        act(8, r(), a(), Refuse, Some(1), Some(4)),
    ];
    assert_eq!(
        views(&acts),
        [
            held(a(), 30, 10, 10, 8, Some(6)),
            held(r(), 30, 10, 0, 8, Some(8))
        ]
    );
}

#[test]
fn an_answer_counts_the_one_act_it_names() {
    let acts = [
        act(1, a(), r(), Ask, Some(1), None),
        act(3, a(), r(), Ask, Some(1), None),
        act(5, r(), a(), Accept, Some(1), Some(1)),
    ];
    assert_eq!(
        views(&acts),
        [
            held(a(), 30, 25, 20, 5, Some(5)),
            held(r(), 30, 25, 20, 5, Some(5))
        ]
    );
}

#[test]
fn a_goodbye_between_two_acts_ends_the_chance_to_respond() {
    let acts = [
        act(4, a(), r(), Ask, Some(1), None),
        act(5, a(), r(), Leave, None, None),
        act(7, r(), a(), Accept, Some(1), Some(4)),
    ];
    // The yes still counts for itself, not for the question.
    assert_eq!(
        views(&acts),
        [
            held(a(), 20, 20, 20, 7, Some(7)),
            held(r(), 20, 20, 20, 7, Some(7))
        ]
    );
}

#[test]
fn two_greetings_that_crossed_answer_each_other() {
    let acts = [
        act(4, a(), r(), Greet, None, None),
        act(5, r(), a(), Greet, None, None),
    ];
    assert_eq!(
        views(&acts),
        [
            held(a(), 20, 0, 10, 5, Some(5)),
            held(r(), 20, 0, 10, 5, Some(5))
        ]
    );
    let together = [
        act(4, a(), r(), Greet, None, None),
        act(4, r(), a(), Greet, None, None),
    ];
    assert_eq!(
        views(&together),
        [
            held(a(), 20, 0, 10, 4, Some(4)),
            held(r(), 20, 0, 10, 4, Some(4))
        ]
    );
}

#[test]
fn crossed_greetings_seen_by_two_steps_count_at_the_later_one() {
    for (first, second) in [(a(), r()), (r(), a())] {
        let acts = [
            act(4, first, second, Greet, None, None),
            act(5, second, first, Greet, None, None),
        ];
        for (resident, other) in [(r(), a()), (a(), r())] {
            let one = after(&town(), &state(fields(resident)), 5, &acts[..1]);
            let heard = [held(other, 10, 0, 0, 4, None)];
            assert_eq!(one.fields().relationships, heard);
            let two = after(&town(), &one, 6, &acts);
            let answered = [held(other, 20, 0, 10, 5, Some(5))];
            assert_eq!(two.fields().relationships, answered);
        }
    }
}

#[test]
fn closeness_stays_within_its_scale() {
    let start = holding(r(), vec![held(a(), 1000, 990, -995, 2, Some(2))]);
    let acts = [
        act(4, a(), r(), Offer, Some(1), None),
        act(6, r(), a(), Accept, Some(1), Some(4)),
    ];
    let next = after(&town(), &start, 7, &acts);
    assert_eq!(
        next.fields().relationships,
        [held(a(), 1000, 1000, -965, 6, Some(6))]
    );
    let start = holding(r(), vec![held(a(), 0, 0, -995, 2, Some(2))]);
    let turned_down = [
        act(4, r(), a(), Offer, Some(1), None),
        act(6, a(), r(), Refuse, Some(1), Some(4)),
    ];
    let next = after(&town(), &start, 7, &turned_down);
    assert_eq!(
        next.fields().relationships,
        [held(a(), 20, 0, -1000, 6, Some(6))]
    );
}

#[test]
fn a_response_changes_the_faded_values() {
    let start = state(StateRecordFieldsV1 {
        horizon: Some(300),
        relationships: vec![held(a(), 20, 50, -50, 4, Some(4))],
        ..fields(r())
    });
    let acts = [
        act(301, a(), r(), Ask, Some(1), None),
        act(303, r(), a(), Accept, Some(1), Some(301)),
    ];
    let next = after(&town(), &start, 304, &acts);
    assert_eq!(
        next.fields().relationships,
        [held(a(), 38, 73, -28, 303, Some(303))]
    );
}

#[test]
fn words_without_an_answer_leave_closeness_as_stored() {
    let start = state(StateRecordFieldsV1 {
        horizon: Some(200),
        relationships: vec![held(a(), 20, 20, 0, 4, Some(4))],
        ..fields(r())
    });
    let ask = [act(254, a(), r(), Ask, Some(1), None)];
    let next = after(&town(), &start, 255, &ask);
    assert_eq!(
        next.fields().relationships,
        [held(a(), 28, 20, 0, 254, Some(4))]
    );
    let read = prompt_state(&rules(), &next, 0, 304);
    assert_eq!(read.relationships.first().map(|held| held.trust), Some(17));
}

#[test]
fn friendships_fade_when_read_and_a_forgotten_one_is_left_out() {
    let start = holding(
        r(),
        vec![
            held(a(), 20, -30, 0, 10, Some(10)),
            held(b(), 20, 0, 0, 10, None),
        ],
    );
    let read = prompt_state(&rules(), &start, 3, 260);
    assert_eq!((read.resident, read.phase, read.goals.len()), (r(), 3, 0));
    let faded_to = |entity, familiarity, trust| RelationshipV1 {
        entity,
        familiarity,
        trust,
        affinity: 0,
    };
    assert_eq!(
        read.relationships,
        [faded_to(a(), 18, -28), faded_to(b(), 18, 0)]
    );
    let later = prompt_state(&rules(), &start, 3, 2010);
    assert_eq!(later.relationships, [faded_to(a(), 0, -10)]);
    assert_eq!((faded(20, 10, 9, 100), faded(-3, 0, 900, 100)), (20, 0));
    assert_eq!(faded(20, 10, 2010, 0), 20);
}

#[test]
fn a_tick_with_nothing_to_say_still_takes_in_what_happened() {
    let mut room = town();
    room.targets = [a(), b()].into();
    let acts = [act(5, a(), b(), Leave, None, None)];
    let history = ResidentHistoryV1::try_new(a(), &items_of(a(), &acts)).test_ok();
    assert_eq!(resident_catalogue(&room, &history, 6).len(), 1);
    let next = after(&room, &holding(a(), Vec::new()), 6, &acts);
    assert_eq!(next.fields().relationships, [held(b(), 0, 0, 0, 5, None)]);
}

#[test]
fn a_stranger_who_keeps_talking_does_not_push_out_a_friend() {
    let mut room = town();
    room.rules.relationships_max = 1;
    let friend = held(b(), 10, 0, 50, 3, Some(3));
    let acts = [
        act(4, a(), r(), Ask, Some(1), None),
        act(5, a(), r(), Tell, Some(1), None),
    ];
    let kept = after(&room, &holding(r(), vec![friend]), 6, &acts);
    assert_eq!(kept.fields().relationships, [friend]);
    // Among strangers the better known one stays.
    let known = holding(r(), vec![held(b(), 10, 0, 0, 3, None)]);
    let event = step(&room, &known, 6, &acts).test_ok();
    assert_eq!(event.fields().removed_relationships, [b()]);
    assert_eq!(
        event.fields().set_relationships,
        [held(a(), 20, 0, 0, 5, None)]
    );
}

#[test]
fn equal_relationships_are_told_apart_by_entity() {
    let mut room = town();
    room.rules.relationships_max = 1;
    let acts = [
        act(4, b(), r(), Ask, Some(1), None),
        act(4, a(), r(), Ask, Some(1), None),
    ];
    let next = after(&room, &state(fields(r())), 5, &acts);
    assert_eq!(next.fields().relationships, [held(a(), 10, 0, 0, 4, None)]);
}

#[test]
fn an_act_of_two_others_is_refused() {
    let items = [act(4, a(), b(), Greet, None, None).item()];
    assert_eq!(
        resident_step(&town(), &state(fields(r())), 5, &items),
        Err(AgentDecisionError::InconsistentModelRecord)
    );
}
