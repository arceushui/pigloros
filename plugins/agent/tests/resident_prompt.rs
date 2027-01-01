//! What a resident's request shows: the items and acts picked, the entity table
//! and its names, the drop and the labels.

include!("resident_support/shared.rs");

use pos_core::ids::EntityId;
use pos_plugin_agent::protocol::choice::SpeechKindV1;
use pos_plugin_agent::protocol::content::{
    CatalogueEntryV1, ContentActV1, ContentObservationsV1, ContentReferenceV1, ContentValueV1,
    EntityEntryV1, GoalV1, MemoryEntryV1, ObservedItemV1, PastActV1, PromptContentSectionsV1,
    PromptContentV1, RelationshipV1, ResidentStateV1,
};
use pos_plugin_agent::protocol::labels::PromptLabelsV1;
use pos_plugin_agent::protocol::safety::{
    AiParticipationPolicyFieldsV1, AiParticipationPolicyV1, DisclosureModeV1,
};
use pos_plugin_agent::protocol::state::{
    MemoryKeyV1, StateMemoryV1, StateRecordFieldsV1, StateRecordV1, StateRelationshipV1,
};
use pos_plugin_agent::protocol::AgentDecisionError;
use pos_plugin_agent::resident::act::ResidentHistoryV1;
use pos_plugin_agent::resident::prompt::{
    content_rules, display_name, participant_names, resident_content, ParticipantV1,
    ResidentRequestV1,
};
use pos_plugin_agent::resident::render::{render_prompt, PromptTemplateV1};
use pos_plugin_agent::resident::speech::resident_catalogue;
use pos_plugin_agent::resident::step::{ItemEventV1, ItemRoleV1, ItemTriggerV1, MemoryRuleV1};
use pos_plugin_agent::resident::ResidentRoomV1;
use pos_runtime::{RoomParticipantKindV1, RoomParticipantV1};
use std::collections::BTreeMap;
use RoomParticipantKindV1::{Agent, Persona, Society, WorldBody};
use SpeechKindV1::{Accept, Ask, Greet, Offer, Tell};

const LIMIT: usize = 65_536;

fn r() -> EntityId {
    id(0x10)
}

fn p() -> EntityId {
    id(0x90)
}

fn a() -> EntityId {
    id(0xA0)
}

fn b() -> EntityId {
    id(0xB0)
}

fn c() -> EntityId {
    id(0xC0)
}

fn s() -> EntityId {
    id(0xD0)
}

fn w() -> EntityId {
    id(0xE0)
}

const fn listed(entity_id: EntityId, kind: RoomParticipantKindV1) -> RoomParticipantV1 {
    RoomParticipantV1 { entity_id, kind }
}

fn names(revisions: &[Vec<RoomParticipantV1>]) -> BTreeMap<EntityId, ParticipantV1> {
    participant_names(revisions.iter().map(Vec::as_slice))
}

fn town_names() -> BTreeMap<EntityId, ParticipantV1> {
    names(&[vec![
        listed(r(), Agent),
        listed(p(), Persona),
        listed(a(), Agent),
        listed(b(), Agent),
        listed(c(), Agent),
        listed(s(), Society),
        listed(w(), WorldBody),
    ]])
}

/// The room of the persona `0x90` and four agents, with one memory kind.
fn town() -> ResidentRoomV1 {
    let mut room = room(rules());
    room.targets = [r(), p(), a(), b(), c()].into();
    room.persons = [p()].into();
    room.memory_rules = vec![MemoryRuleV1 {
        code: 1,
        trigger: ItemTriggerV1 {
            event: ItemEventV1::Act,
            code: Ask.code(),
            role: ItemRoleV1::Target,
            topic: None,
        },
        salience: 100,
        reinforce: 1,
    }];
    room
}

fn policy(participant_categories: u8, consent_scope: u8) -> AiParticipationPolicyV1 {
    AiParticipationPolicyV1::try_new(AiParticipationPolicyFieldsV1 {
        participant_categories,
        disclosure_mode: DisclosureModeV1::Always,
        consent_scope,
        influence_measurement: false,
        policy_version: 1,
    })
    .test_ok()
}

fn state() -> StateRecordV1 {
    StateRecordV1::try_new(StateRecordFieldsV1 {
        resident: r(),
        horizon: Some(8),
        memory: vec![StateMemoryV1 {
            key: MemoryKeyV1 {
                kind: 1,
                values: vec![ContentValueV1::Entity(w())],
            },
            salience: 100,
            tick: 3,
        }],
        goals: vec![GoalV1 {
            goal: 1,
            progress: 2,
        }],
        relationships: vec![StateRelationshipV1 {
            entity: a(),
            familiarity: 30,
            trust: 5,
            affinity: 5,
            heard: 7,
            exchanged: Some(7),
        }],
    })
    .test_ok()
}

/// A fact about the society.
fn fact(tick: u64, kind: u16, value: i64) -> ObservedItemV1 {
    fact_of(s(), tick, kind, ContentValueV1::Integer(value))
}

const fn fact_of(entity: EntityId, tick: u64, kind: u16, value: ContentValueV1) -> ObservedItemV1 {
    ObservedItemV1::Fact {
        tick,
        entity,
        kind,
        value,
    }
}

/// The resident's acts and what it was told up to Tick 9.
///
/// At Tick 9 the question of `A` at Tick 3 is still open, having waited behind
/// the offer the resident accepted at Tick 7.
fn town_items() -> Vec<ObservedItemV1> {
    let acts = [
        act(1, r(), a(), Greet, None, None),
        act(2, b(), r(), Greet, None, None),
        act(3, a(), r(), Ask, Some(1), None),
        act(4, a(), r(), Offer, Some(1), None),
        act(5, c(), r(), Tell, Some(1), None),
        act(5, r(), b(), Tell, Some(2), None),
        act(6, b(), r(), Tell, Some(2), None),
        act(7, r(), a(), Accept, Some(1), Some(4)),
        act(9, b(), r(), Ask, Some(1), None),
    ];
    let facts = [
        fact(5, 2, 200_000),
        fact(5, 2, 350_000),
        fact(1, 2, 100),
        fact(2, 4, -500_000),
        fact(9, 2, 999),
    ];
    items_of(r(), &acts).into_iter().chain(facts).collect()
}

fn content_of(
    room: &ResidentRoomV1,
    participants: &BTreeMap<EntityId, ParticipantV1>,
    policy: Option<&AiParticipationPolicyV1>,
    items: &[ObservedItemV1],
) -> Result<Option<PromptContentV1>, AgentDecisionError> {
    let state = state();
    let request = ResidentRequestV1 {
        room,
        participants,
        policy,
        state: &state,
        tick: 9,
        phase: 3,
    };
    resident_content(&request, items)
}

fn town_content() -> PromptContentV1 {
    let allowed = policy(2, 8);
    content_of(&town(), &town_names(), Some(&allowed), &town_items())
        .test_ok()
        .test_ok()
}

fn named(entity: EntityId, kind: u16, name: &str) -> EntityEntryV1 {
    EntityEntryV1::Named {
        entity,
        kind,
        display_name: name.to_owned(),
    }
}

/// An act of `actor` toward the resident on a topic, as the resident heard it.
fn heard(tick: u64, actor: EntityId, kind: u16, topic: u16) -> ObservedItemV1 {
    ObservedItemV1::Act {
        tick,
        actor,
        act: content_act(kind, r(), vec![ContentValueV1::Code(topic)]),
        words: None,
    }
}

const fn content_act(kind: u16, target: EntityId, arguments: Vec<ContentValueV1>) -> ContentActV1 {
    ContentActV1 {
        kind,
        target: Some(ContentReferenceV1::Entity(target)),
        reference: None,
        arguments,
    }
}

#[test]
fn a_request_shows_the_window_the_named_acts_and_the_latest_facts() {
    let content = town_content();
    let history = ResidentHistoryV1::try_new(r(), &town_items()).test_ok();
    let catalogue = resident_catalogue(&town(), &history, 9);
    let observations = ContentObservationsV1 {
        entities: vec![
            named(r(), 2, "agent 1"),
            named(p(), 1, "persona 1"),
            named(a(), 2, "agent 2"),
            named(b(), 2, "agent 3"),
            named(c(), 2, "agent 4"),
            named(s(), 3, "society 1"),
            named(w(), 4, "world-body 1"),
        ],
        // The offer at Tick 4 is a Tick too old and no entry names it.
        observed: vec![
            fact(2, 4, -500_000),
            heard(3, a(), 2, 1),
            heard(5, c(), 3, 1),
            fact(5, 2, 350_000),
            heard(6, b(), 3, 2),
        ],
    };
    let accepted = vec![ContentValueV1::Code(1), ContentValueV1::Integer(4)];
    let expected = PromptContentV1::try_new(
        PromptContentSectionsV1 {
            observations,
            memory: vec![MemoryEntryV1 {
                kind: 1,
                values: vec![ContentValueV1::Entity(w())],
                score: (100 << 32) + 3,
            }],
            state: ResidentStateV1 {
                resident: r(),
                phase: 3,
                goals: vec![GoalV1 {
                    goal: 1,
                    progress: 2,
                }],
                relationships: vec![RelationshipV1 {
                    entity: a(),
                    familiarity: 30,
                    trust: 5,
                    affinity: 5,
                }],
            },
            catalogue,
            acts: vec![
                PastActV1 {
                    tick: 5,
                    act: content_act(3, b(), vec![ContentValueV1::Code(2)]),
                },
                PastActV1 {
                    tick: 7,
                    act: content_act(5, a(), accepted),
                },
            ],
        },
        &content_rules(town_names().into_keys().collect(), [1].into()),
    )
    .test_ok();
    assert_eq!(content, expected);
    let answer = CatalogueEntryV1 {
        act: content_act(5, a(), vec![ContentValueV1::Integer(3)]),
        topic: Some(1),
    };
    assert!(content.sections().catalogue.contains(&answer));
}

#[test]
fn a_room_that_leaves_only_wait_makes_no_request() {
    let names = town_names();
    let items = town_items();
    assert_eq!(content_of(&town(), &names, None, &items), Ok(None));
    let no_scope = policy(2, 7);
    assert_eq!(
        content_of(&town(), &names, Some(&no_scope), &items),
        Ok(None)
    );
    let mut alone = town();
    alone.targets = [r()].into();
    let allowed = policy(2, 8);
    assert_eq!(content_of(&alone, &names, Some(&allowed), &items), Ok(None));
}

#[test]
fn items_the_content_cannot_hold_are_refused() {
    let allowed = policy(2, 8);
    let others = [act(3, a(), b(), Ask, Some(1), None).item()];
    assert_eq!(
        content_of(&town(), &town_names(), Some(&allowed), &others),
        Err(AgentDecisionError::InconsistentModelRecord)
    );
    let mut unlisted = town_names();
    unlisted.remove(&c());
    assert_eq!(
        content_of(&town(), &unlisted, Some(&allowed), &town_items()),
        Err(AgentDecisionError::InvalidPromptContent)
    );
}

#[test]
fn the_code_sets_are_those_of_act_table_version_1() {
    let rules = content_rules([r()].into(), [9].into());
    assert_eq!(rules.entities, [r()].into());
    assert_eq!(rules.participant_kinds, [1, 2, 3, 4].into());
    assert_eq!(rules.fact_kinds, [2, 3, 4, 5, 6].into());
    assert_eq!(rules.act_kinds, [0, 1, 2, 3, 4, 5, 6, 7].into());
    assert_eq!(rules.memory_kinds, [9].into());
}

#[test]
fn a_drop_takes_memory_and_then_the_oldest_act_no_entry_names() {
    let content = town_content();
    let first = content.drop_next().test_ok();
    assert!(first.sections().memory.is_empty());
    assert_eq!(
        first.sections().observations.observed,
        content.sections().observations.observed
    );
    // The world body was named by that memory entry alone.
    let entities = &content.sections().observations.entities;
    assert_eq!(first.sections().observations.entities, entities[..6]);
    let second = first.drop_next().test_ok();
    let third = second.drop_next().test_ok();
    let observed = &third.sections().observations.observed;
    assert_eq!(
        second.sections().observations.observed.len(),
        observed.len() + 1
    );
    assert!(second
        .sections()
        .observations
        .observed
        .contains(&heard(6, b(), 3, 2)));
    // The named question and the facts stay.
    assert_eq!(
        *observed,
        [
            fact(2, 4, -500_000),
            heard(3, a(), 2, 1),
            fact(5, 2, 350_000),
        ]
    );
    assert_eq!(third.drop_next(), None);
}

/// Sections of a resident alone, with `memory` and a name of `name` bytes.
fn alone(name: usize, memory: Vec<MemoryEntryV1>) -> PromptContentSectionsV1<PastActV1> {
    PromptContentSectionsV1 {
        observations: ContentObservationsV1 {
            entities: vec![named(r(), 2, &"x".repeat(name))],
            observed: Vec::new(),
        },
        memory,
        state: ResidentStateV1 {
            resident: r(),
            phase: 0,
            goals: Vec::new(),
            relationships: Vec::new(),
        },
        catalogue: Vec::new(),
        acts: Vec::new(),
    }
}

fn entry(code: u16, score: i64) -> MemoryEntryV1 {
    MemoryEntryV1 {
        kind: 1,
        values: vec![ContentValueV1::Code(code)],
        score,
    }
}

fn fitted(name: usize) -> Result<PromptContentV1, AgentDecisionError> {
    let rules = content_rules([r()].into(), [1].into());
    PromptContentV1::try_fitted(alone(name, vec![entry(1, 1)]), &rules)
}

#[test]
fn a_record_of_65_536_bytes_drops_nothing_and_a_longer_one_does() {
    let short = fitted(1000).test_ok().encode().len();
    let full = 1000 + LIMIT - short;
    let record = fitted(full).test_ok();
    assert_eq!(record.encode().len(), LIMIT);
    assert_eq!(record.sections().memory.len(), 1);
    let over = fitted(full + 1).test_ok();
    assert!(over.sections().memory.is_empty());
    // With nothing left to drop the record is refused.
    assert_eq!(
        fitted(full + 1000),
        Err(AgentDecisionError::InvalidPromptContent)
    );
}

#[test]
fn of_equal_scores_the_later_entry_is_dropped_first() {
    let rules = content_rules([r()].into(), [1].into());
    let memory = vec![entry(1, 20), entry(2, 30), entry(3, 20)];
    let content = PromptContentV1::try_fitted(alone(7, memory), &rules).test_ok();
    let held = &content.sections().memory;
    assert_eq!(held[0], entry(2, 30));
    let dropped = content.drop_next().test_ok();
    assert_eq!(dropped.sections().memory, held[..2]);
    let again = dropped.drop_next().test_ok();
    assert_eq!(again.sections().memory, held[..1]);
}

#[test]
fn only_an_entry_with_a_tick_names_an_act_and_stand_ins_stay() {
    let mut sections = alone(7, Vec::new());
    let table = &mut sections.observations.entities;
    table.push(named(a(), 2, "agent 2"));
    table.push(EntityEntryV1::StandIn { rank: 1, kind: 1 });
    sections.observations.observed = vec![heard(3, a(), 2, 1)];
    // An entry aimed at `A` that answers nothing.
    sections.catalogue = vec![CatalogueEntryV1 {
        act: content_act(1, a(), vec![ContentValueV1::Code(3)]),
        topic: None,
    }];
    let rules = content_rules([r(), a()].into(), [1].into());
    let content = PromptContentV1::try_fitted(sections, &rules).test_ok();
    let dropped = content.drop_next().test_ok();
    assert!(dropped.sections().observations.observed.is_empty());
    assert_eq!(
        dropped.sections().observations.entities,
        content.sections().observations.entities
    );
}

#[test]
fn the_latest_fact_is_kept_for_each_society_and_kind() {
    let other = id(0xD8);
    let participants = names(&[vec![
        listed(r(), Agent),
        listed(p(), Persona),
        listed(a(), Agent),
        listed(b(), Agent),
        listed(c(), Agent),
        listed(s(), Society),
        listed(other, Society),
        listed(w(), WorldBody),
    ]]);
    let integer = ContentValueV1::Integer;
    let items = [
        fact_of(s(), 5, 2, integer(1)),
        fact_of(other, 6, 2, integer(2)),
        fact_of(s(), 7, 3, integer(3)),
    ];
    let allowed = policy(2, 8);
    let content = content_of(&town(), &participants, Some(&allowed), &items)
        .test_ok()
        .test_ok();
    assert_eq!(content.sections().observations.observed, items);
}

#[test]
fn the_entity_table_counts_every_place_that_names_an_entity() {
    // Each of these is named in one place only, and `0x90` nowhere.
    let mut sections = alone(7, Vec::new());
    let table = &mut sections.observations.entities;
    for entity in [p(), a(), b(), c(), s(), w()] {
        table.push(named(entity, 2, "someone"));
    }
    sections.state.relationships = vec![RelationshipV1 {
        entity: a(),
        familiarity: 10,
        trust: 0,
        affinity: 0,
    }];
    // `B` is who the resident greeted, and `C` what that act refers to.
    let mut greeting = content_act(1, b(), Vec::new());
    greeting.reference = Some(ContentReferenceV1::Entity(c()));
    sections.acts = vec![PastActV1 {
        tick: 4,
        act: greeting,
    }];
    // `0xD0` is who a fact is about, and `0xE0` its value.
    sections.observations.observed = vec![fact_of(s(), 3, 2, ContentValueV1::Entity(w()))];
    let rules = content_rules([r(), p(), a(), b(), c(), s(), w()].into(), [1].into());
    let content = PromptContentV1::try_fitted(sections, &rules).test_ok();
    let listed = [a(), b(), c(), s(), w()].map(|entity| named(entity, 2, "someone"));
    let entities = &content.sections().observations.entities;
    assert_eq!(entities[1..], listed);
}

#[test]
fn a_topic_is_named_by_whichever_section_alone_holds_it() {
    let mut sections = alone(7, vec![entry(4, 1)]);
    sections
        .observations
        .entities
        .push(named(a(), 2, "agent 2"));
    sections.observations.observed = vec![heard(3, a(), 2, 2)];
    sections.acts = vec![PastActV1 {
        tick: 4,
        act: content_act(3, a(), vec![ContentValueV1::Code(3)]),
    }];
    let wait = ContentActV1 {
        kind: 0,
        target: None,
        reference: None,
        arguments: Vec::new(),
    };
    sections.catalogue = vec![CatalogueEntryV1 {
        act: wait,
        topic: None,
    }];
    let rules = content_rules([r(), a()].into(), [1].into());
    let content = PromptContentV1::try_new(sections, &rules).test_ok();
    let room = PromptLabelsV1 {
        topics: labels(&[(1, "art"), (2, "weather"), (3, "money"), (4, "rest")]),
        goals: BTreeMap::new(),
        memory_kinds: labels(&[(1, "met")]),
    };
    let picked = PromptLabelsV1::try_of(&content, &room).test_ok();
    assert_eq!(
        picked.topics,
        labels(&[(2, "weather"), (3, "money"), (4, "rest")])
    );
}

#[test]
fn a_name_is_its_kind_and_the_next_number_of_that_kind_for_good() {
    let first = vec![
        listed(c(), Agent),
        listed(a(), Agent),
        listed(s(), Society),
        listed(p(), Persona),
        listed(w(), WorldBody),
    ];
    // A later revision adds an id that sorts first and removes the persona.
    let second = vec![listed(r(), Agent), listed(a(), Agent)];
    // The persona is listed again, and `A` under another kind.
    let third = vec![
        listed(p(), Persona),
        listed(a(), Persona),
        listed(b(), Persona),
    ];
    let named: Vec<(EntityId, String)> = names(&[first, second, third])
        .into_iter()
        .map(|(entity, participant)| (entity, participant.display_name))
        .collect();
    let expected = [
        (r(), "agent 3"),
        (p(), "persona 1"),
        (a(), "agent 1"),
        (b(), "persona 2"),
        (c(), "agent 2"),
        (s(), "society 1"),
        (w(), "world-body 1"),
    ];
    assert_eq!(
        named,
        expected.map(|(entity, name)| (entity, name.to_owned()))
    );
}

#[test]
fn no_number_past_999_999_is_given() {
    assert_eq!(
        display_name(Agent, 999_999),
        Some("agent 999999".to_owned())
    );
    assert_eq!(display_name(Agent, 1_000_000), None);
}

fn labels(pairs: &[(u16, &str)]) -> BTreeMap<u16, String> {
    pairs
        .iter()
        .map(|&(code, label)| (code, label.to_owned()))
        .collect()
}

fn room_labels() -> PromptLabelsV1 {
    PromptLabelsV1 {
        topics: labels(&[(1, "weather"), (2, "money"), (3, "art")]),
        goals: labels(&[(1, "make a friend"), (2, "rest")]),
        memory_kinds: labels(&[(1, "met"), (3, "talk")]),
    }
}

fn golden_labels() -> String {
    let vectors: BTreeMap<String, String> =
        serde_json::from_str(include_str!("vectors/resident/vectors.json")).test_ok();
    vectors.get("labels").cloned().test_ok()
}

#[test]
fn the_labels_of_a_request_are_those_of_the_codes_it_names() {
    let content = town_content();
    let picked = PromptLabelsV1::try_of(&content, &room_labels()).test_ok();
    let expected = PromptLabelsV1 {
        topics: labels(&[(1, "weather"), (2, "money")]),
        goals: labels(&[(1, "make a friend")]),
        memory_kinds: labels(&[(1, "met")]),
    };
    assert_eq!(picked, expected);
    assert!(picked.fits(&content));
    assert!(!room_labels().fits(&content));
    let mut lacking = room_labels();
    lacking.goals.clear();
    assert_eq!(
        PromptLabelsV1::try_of(&content, &lacking),
        Err(AgentDecisionError::InvalidPromptContent)
    );
    // The dropped memory takes its kind's label with it.
    let dropped = content.drop_next().test_ok();
    let after = PromptLabelsV1::try_of(&dropped, &room_labels()).test_ok();
    assert!(after.memory_kinds.is_empty());

    let template = PromptTemplateV1 {
        opening: "",
        closing: "",
    };
    let table: Vec<String> = ('A'..='Z').map(String::from).collect();
    let prompt = render_prompt(&content, &picked, 9, template, &table).test_ok();
    assert!(prompt
        .text()
        .starts_with("You are agent 1. It is Tick 9.\n"));
    assert!(prompt
        .listing()
        .contains("\"weather\", answering their question of Tick 3\n"));
}

#[test]
fn labels_have_one_byte_form_within_their_bounds() {
    let record = PromptLabelsV1 {
        topics: labels(&[(1, "weather"), (2, "money")]),
        goals: labels(&[(1, "make a friend")]),
        memory_kinds: labels(&[(3, "talk")]),
    };
    let bytes = record.encode();
    assert_eq!(hex(&bytes), golden_labels());
    assert_eq!(PromptLabelsV1::decode(&bytes), Ok(record));

    let one = |label: &str| PromptLabelsV1 {
        topics: labels(&[(1, label)]),
        ..PromptLabelsV1::default()
    };
    let longest = one(&"x".repeat(64));
    assert_eq!(PromptLabelsV1::decode(&longest.encode()), Ok(longest));
    for label in [String::new(), "x".repeat(65), "a\nb".to_owned()] {
        assert_eq!(
            PromptLabelsV1::decode(&one(&label).encode()),
            Err(AgentDecisionError::InvalidPromptContent)
        );
    }
    // Two codes in the wrong order.
    let unsorted = [
        0x83, 0x82, 0x82, 0x02, 0x61, 0x61, 0x82, 0x01, 0x61, 0x62, 0x80, 0x80,
    ];
    assert_eq!(
        PromptLabelsV1::decode(&unsorted),
        Err(AgentDecisionError::MalformedWire)
    );
}

#[test]
fn labels_are_at_most_26_888_bytes() {
    let full = |count: u16| -> BTreeMap<u16, String> {
        (1000..1000 + count)
            .map(|code| (code, "x".repeat(64)))
            .collect()
    };
    let mut record = PromptLabelsV1 {
        topics: full(256),
        goals: full(64),
        memory_kinds: full(64),
    };
    let bytes = record.encode();
    assert_eq!(bytes.len(), 26_888);
    assert_eq!(PromptLabelsV1::decode(&bytes), Ok(record.clone()));
    record.memory_kinds.insert(1, "x".to_owned());
    assert_eq!(
        PromptLabelsV1::decode(&record.encode()),
        Err(AgentDecisionError::MalformedWire)
    );
}
