//! The canonical prompt: its exact text, and what it refuses to render.

use pos_core::ids::EntityId;
use pos_plugin_agent::protocol::content::{
    CatalogueEntryV1, ContentActV1, ContentObservationsV1, ContentReferenceV1, ContentRulesV1,
    ContentValueV1, EntityEntryV1, GoalV1, MemoryEntryV1, ObservedItemV1, PastActV1,
    PromptContentSectionsV1, PromptContentV1, RelationshipV1, ResidentStateV1,
};
use pos_plugin_agent::protocol::labels::PromptLabelsV1;
use pos_plugin_agent::protocol::AgentDecisionError;
use pos_plugin_agent::resident::render::{
    render_prompt, renderer_code_hash, CanonicalPromptV1, PromptTemplateV1,
};
use std::collections::{BTreeMap, BTreeSet};
use ContentValueV1::{Boolean, Code, Entity, Integer};

const REFUSED: Result<CanonicalPromptV1, AgentDecisionError> =
    Err(AgentDecisionError::InvalidPromptContent);

const TEMPLATE: PromptTemplateV1<'static> = PromptTemplateV1 {
    opening: "<start>\n",
    closing: "<end>",
};

const SITUATION: &str = r#"You are agent 1. It is Tick 14.

In the room:
- agent 2
- agent 3
- society 1
- Person 1 (persona)

Your goals:
- "make a \"friend\"": progress 2
- "rest \\ sleep": progress 0

How you stand with others:
- agent 2: familiarity 20, trust -5, affinity 10

What you remember, most important first:
- "talk": agent 2, you, "weather"
- "news": society 1, 0.35

What you noticed, oldest first:
- Tick 1, society 1: trust 0.35
- Tick 2, society 1: opinion -0.5
- Tick 3, society 1: economy 2
- Tick 4, society 1: culture 0
- Tick 5, society 1: polarization -0.000001
- Tick 6, agent 2 -> you: ask, topic "weather"
- Tick 7, agent 3 -> you: accept, about society 1, topic "money", agent 2, true, answering the act of Tick 3
- Tick 8, agent 2 -> you: tell news, topic "weather", saying "say \"hi\" now\\"
- Tick 9, society 1: trust 10
- Tick 10, society 1: opinion 12.000001

What you did lately, oldest first:
- you -> agent 3: greet
- you -> agent 2: offer, topic "weather"
- you -> agent 2: refuse, topic "weather", answering the act of Tick 2
- you -> a person: say goodbye
- you: do nothing
"#;

const LISTING: &str = r#"
What you can do now:
A) do nothing
B) greet, whom: list 1
C) ask, whom: list 3
D) tell news, whom: list 3
E) accept, whom: list 5
F) say goodbye, whom: list 6
list 1:
A) agent 2
B) agent 3, answering the act of Tick 5
list 2:
A) "weather"
B) "money"
list 3:
A) agent 2, topic: list 2
B) agent 3, topic: list 2
list 4:
A) "money", answering the act of Tick 6
B) "weather", answering the act of Tick 7
list 5:
A) agent 2, topic: list 4
list 6:
A) agent 2
"#;

/// The entity whose 16 bytes count up from `start`.
fn id(start: u8) -> EntityId {
    let mut bytes = [0_u8; 16];
    for (byte, value) in bytes.iter_mut().zip(start..) {
        *byte = value;
    }
    EntityId::from_ulid(ulid::Ulid::from(bytes))
}

fn r() -> EntityId {
    id(0x10)
}

fn a() -> EntityId {
    id(0xA0)
}

fn b() -> EntityId {
    id(0xB0)
}

fn s() -> EntityId {
    id(0xD0)
}

/// Rules that also admit kinds the renderer has no word for.
fn loose_rules() -> ContentRulesV1 {
    ContentRulesV1 {
        entities: [r(), a(), b(), s()].into(),
        participant_kinds: (0..=5).collect(),
        fact_kinds: (1..=7).collect(),
        act_kinds: (0..=8).collect(),
        memory_kinds: BTreeSet::from([1, 2]),
    }
}

fn act(kind: u16, target: Option<EntityId>, arguments: Vec<ContentValueV1>) -> ContentActV1 {
    ContentActV1 {
        kind,
        target: target.map(ContentReferenceV1::Entity),
        reference: None,
        arguments,
    }
}

fn named(entity: EntityId, kind: u16, name: &str) -> EntityEntryV1 {
    EntityEntryV1::Named {
        entity,
        kind,
        display_name: name.to_owned(),
    }
}

fn sections() -> PromptContentSectionsV1<PastActV1> {
    PromptContentSectionsV1 {
        observations: ContentObservationsV1 {
            entities: vec![
                named(r(), 2, "agent 1"),
                named(a(), 2, "agent 2"),
                named(b(), 2, "agent 3"),
                named(s(), 3, "society 1"),
            ],
            observed: Vec::new(),
        },
        memory: Vec::new(),
        state: ResidentStateV1 {
            resident: r(),
            phase: 1,
            goals: Vec::new(),
            relationships: Vec::new(),
        },
        catalogue: Vec::new(),
        acts: Vec::new(),
    }
}

fn record(sections: PromptContentSectionsV1<PastActV1>) -> PromptContentV1 {
    PromptContentV1::try_new(sections, &loose_rules()).unwrap_or_else(|error| {
        std::panic::resume_unwind(Box::new(format!("unexpected fixture error: {error:?}")))
    })
}

fn fact(tick: u64, kind: u16, value: ContentValueV1) -> ObservedItemV1 {
    ObservedItemV1::Fact {
        tick,
        entity: s(),
        kind,
        value,
    }
}

fn heard(tick: u64, actor: EntityId, act: ContentActV1, words: Option<&str>) -> ObservedItemV1 {
    ObservedItemV1::Act {
        tick,
        actor,
        act,
        words: words.map(str::to_owned),
    }
}

fn observed() -> Vec<ObservedItemV1> {
    // No speech act holds an entity or a truth value; the record may.
    let arguments = vec![Code(2), Entity(a()), Boolean(true), Integer(3)];
    let mut accept = act(5, Some(r()), arguments);
    accept.reference = Some(ContentReferenceV1::Entity(s()));
    vec![
        fact(1, 2, Integer(350_000)),
        fact(2, 3, Integer(-500_000)),
        fact(3, 4, Integer(2_000_000)),
        fact(4, 5, Integer(0)),
        fact(5, 6, Integer(-1)),
        heard(6, a(), act(2, Some(r()), vec![Code(1)]), None),
        heard(7, b(), accept, None),
        heard(
            8,
            a(),
            act(3, Some(r()), vec![Code(1)]),
            Some("say \"hi\"\nnow\\"),
        ),
        fact(9, 2, Integer(10_000_000)),
        fact(10, 3, Integer(12_000_001)),
    ]
}

fn own_acts() -> Vec<PastActV1> {
    let mut leave = act(7, None, Vec::new());
    leave.target = Some(ContentReferenceV1::StandIn(0));
    [
        act(1, Some(b()), Vec::new()),
        act(4, Some(a()), vec![Code(1)]),
        act(6, Some(a()), vec![Code(1), Integer(2)]),
        leave,
        act(0, None, Vec::new()),
    ]
    .into_iter()
    .zip(1..)
    .map(|(act, tick)| PastActV1 { tick, act })
    .collect()
}

fn offered(kind: u16, target: EntityId, topic: u16) -> CatalogueEntryV1 {
    CatalogueEntryV1 {
        act: act(kind, Some(target), Vec::new()),
        topic: Some(topic),
    }
}

const fn untopical(act: ContentActV1) -> CatalogueEntryV1 {
    CatalogueEntryV1 { act, topic: None }
}

fn catalogue() -> Vec<CatalogueEntryV1> {
    let mut entries = vec![
        untopical(act(0, None, Vec::new())),
        untopical(act(1, Some(a()), Vec::new())),
        untopical(act(1, Some(b()), vec![Integer(5)])),
        untopical(act(7, Some(a()), Vec::new())),
        CatalogueEntryV1 {
            act: act(5, Some(a()), vec![Integer(7)]),
            topic: Some(1),
        },
        CatalogueEntryV1 {
            act: act(5, Some(a()), vec![Integer(6)]),
            topic: Some(2),
        },
    ];
    for kind in [2, 3] {
        for target in [a(), b()] {
            entries.extend([offered(kind, target, 1), offered(kind, target, 2)]);
        }
    }
    entries
}

fn full() -> PromptContentV1 {
    let mut full = sections();
    full.observations
        .entities
        .push(EntityEntryV1::StandIn { rank: 1, kind: 1 });
    full.observations.observed = observed();
    full.memory = vec![
        MemoryEntryV1 {
            kind: 1,
            values: vec![Entity(a()), Entity(r()), Code(1)],
            score: 50,
        },
        MemoryEntryV1 {
            kind: 2,
            values: vec![Entity(s()), Integer(350_000)],
            score: 40,
        },
    ];
    full.state.goals = vec![
        GoalV1 {
            goal: 1,
            progress: 2,
        },
        GoalV1 {
            goal: 2,
            progress: 0,
        },
    ];
    full.state.relationships = vec![RelationshipV1 {
        entity: a(),
        familiarity: 20,
        trust: -5,
        affinity: 10,
    }];
    full.catalogue = catalogue();
    full.acts = own_acts();
    record(full)
}

fn labels(content: &PromptContentV1) -> PromptLabelsV1 {
    let of = |pairs: &[(u16, &str)]| -> BTreeMap<u16, String> {
        pairs
            .iter()
            .map(|&(code, label)| (code, label.to_owned()))
            .collect()
    };
    let room = PromptLabelsV1 {
        topics: of(&[(1, "weather"), (2, "money")]),
        goals: of(&[(1, "make a \"friend\""), (2, "rest \\ sleep")]),
        memory_kinds: of(&[(1, "talk"), (2, "news")]),
    };
    PromptLabelsV1::try_of(content, &room).unwrap_or_default()
}

fn table(length: usize) -> Vec<String> {
    ('A'..='Z').take(length).map(String::from).collect()
}

fn render(
    content: &PromptContentV1,
    length: usize,
) -> Result<CanonicalPromptV1, AgentDecisionError> {
    render_prompt(content, &labels(content), 14, TEMPLATE, &table(length))
}

#[test]
fn a_prompt_has_exactly_this_text() -> Result<(), AgentDecisionError> {
    // The six acts of the first step take the whole of this table.
    let prompt = render(&full(), 6)?;
    assert_eq!(prompt.listing(), LISTING);
    assert_eq!(
        prompt.text(),
        ["<start>\n", SITUATION, LISTING, "<end>"].concat()
    );
    Ok(())
}

#[test]
fn a_label_table_shorter_than_a_list_is_refused() -> Result<(), AgentDecisionError> {
    // The acts of the first step.
    assert_eq!(render(&full(), 5), REFUSED);
    // The targets of a greeting.
    let mut greetings = sections();
    greetings.catalogue = vec![
        untopical(act(1, Some(a()), Vec::new())),
        untopical(act(1, Some(b()), Vec::new())),
    ];
    assert_eq!(render(&record(greetings), 1), REFUSED);
    // The topics of a question.
    let mut questions = sections();
    questions.catalogue = vec![offered(2, a(), 1), offered(2, a(), 2)];
    let questions = record(questions);
    assert_eq!(render(&questions, 1), REFUSED);
    let prompt = render(&questions, 2)?;
    assert!(prompt
        .listing()
        .ends_with("list 2:\nA) agent 2, topic: list 1\n"));
    Ok(())
}

#[test]
fn labels_that_are_not_those_of_the_content_are_refused() {
    let content = full();
    let mut more = labels(&content);
    more.topics.insert(3, "art".to_owned());
    let mut fewer = labels(&content);
    fewer.topics.remove(&2);
    for labels in [more, fewer] {
        let refused = render_prompt(&content, &labels, 14, TEMPLATE, &table(6));
        assert_eq!(refused, REFUSED);
    }
}

#[test]
fn a_kind_without_a_word_is_refused() {
    let unknown = || act(8, Some(a()), Vec::new());
    let mut said = sections();
    said.observations.observed = vec![heard(1, a(), unknown(), None)];
    let mut done = sections();
    done.acts = vec![PastActV1 {
        tick: 1,
        act: unknown(),
    }];
    let mut offered = sections();
    offered.catalogue = vec![untopical(unknown())];
    let mut records = vec![said, done, offered];
    // A fact is a number.
    let mut wordless = sections();
    wordless.observations.observed = vec![fact(1, 2, Boolean(true))];
    records.push(wordless);
    for kind in [1, 7] {
        let mut seen = sections();
        seen.observations.observed = vec![fact(1, kind, Integer(1))];
        records.push(seen);
    }
    for kind in [0, 5] {
        let mut hidden = sections();
        hidden
            .observations
            .entities
            .push(EntityEntryV1::StandIn { rank: 1, kind });
        records.push(hidden);
    }
    for sections in records {
        assert_eq!(render(&record(sections), 6), REFUSED);
    }
}

#[test]
fn the_renderer_hash_is_that_of_its_source() {
    let source = include_bytes!("../src/resident/render.rs");
    assert_eq!(renderer_code_hash(), *blake3::hash(source).as_bytes());
}
