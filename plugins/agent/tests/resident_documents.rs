//! The four room documents: the golden vectors and each bound of their members.

use pos_plugin_agent::resident::documents::{
    check_templates, goal_rules, memory_rules, topic_codes, MAX_DOCUMENT_BYTES,
};
use pos_plugin_agent::resident::rules::ResidentAdmissionError;
use pos_plugin_agent::resident::step::{
    GoalProgressV1, GoalRuleV1, ItemEventV1, ItemRoleV1, ItemTriggerV1, MemoryRuleV1,
};
use std::collections::{BTreeMap, BTreeSet};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const INVALID: ResidentAdmissionError = ResidentAdmissionError::DocumentInvalid;

type Check = fn(&[u8]) -> Result<(), ResidentAdmissionError>;

fn goals(bytes: &[u8]) -> Result<(), ResidentAdmissionError> {
    goal_rules(bytes).map(drop)
}

fn memory(bytes: &[u8]) -> Result<(), ResidentAdmissionError> {
    memory_rules(bytes).map(drop)
}

fn topics(bytes: &[u8]) -> Result<(), ResidentAdmissionError> {
    topic_codes(bytes).map(drop)
}

const CHECKS: [(&str, Check); 4] = [
    ("resident_goals", goals),
    ("resident_memory_codes", memory),
    ("speech_topics", topics),
    ("speech_templates", check_templates),
];

/// Asserts that `check` accepts `document` exactly when `accepted`.
fn assert_check(check: Check, document: &str, accepted: bool) {
    let expected = if accepted { Ok(()) } else { Err(INVALID) };
    assert_eq!(check(document.as_bytes()), expected, "{document}");
}

fn vectors() -> Result<BTreeMap<String, BTreeMap<String, String>>, serde_json::Error> {
    serde_json::from_str(include_str!("vectors/room_documents/vectors.json"))
}

#[test]
fn each_golden_document_is_read_and_its_three_refused_forms_are_not() -> TestResult {
    let vectors = vectors()?;
    for (name, check) in CHECKS {
        let vector = &vectors[name];
        let document = &vector["document"];
        assert_eq!(
            blake3::hash(document.as_bytes()).to_hex().as_str(),
            vector["blake3"]
        );
        assert_check(check, document, true);
        for refused in ["extra_member", "wrong_order", "non_canonical"] {
            assert_check(check, &vector[refused], false);
        }
    }
    Ok(())
}

#[test]
fn the_golden_documents_give_their_rules() -> TestResult {
    let vectors = vectors()?;
    let document = |name: &str| vectors[name]["document"].as_bytes();
    let trigger = |role| ItemTriggerV1 {
        event: ItemEventV1::Act,
        code: 1,
        role,
        topic: None,
    };
    assert_eq!(
        goal_rules(document("resident_goals")),
        Ok(vec![GoalRuleV1 {
            code: 1,
            progress: vec![GoalProgressV1 {
                trigger: trigger(ItemRoleV1::Actor),
                delta: 1,
            }],
            target: 10,
        }])
    );
    assert_eq!(
        memory_rules(document("resident_memory_codes")),
        Ok(vec![MemoryRuleV1 {
            code: 1,
            trigger: trigger(ItemRoleV1::Target),
            salience: 100,
            reinforce: 10,
        }])
    );
    assert_eq!(
        topic_codes(document("speech_topics")),
        Ok(BTreeSet::from([1]))
    );
    Ok(())
}

fn trigger_json(code: u16, event: &str, role: &str, topic: &str) -> String {
    format!(r#"{{"code":{code},"event":"{event}","role":"{role}","topic":{topic}}}"#)
}

fn kind_json(code: u16, label: &str, reinforce: u32, salience: u32, trigger: &str) -> String {
    format!(
        r#"{{"code":{code},"label":"{label}","reinforce":{reinforce},"salience":{salience},"trigger":{trigger}}}"#
    )
}

fn memory_json(kinds: &[String]) -> String {
    format!(
        r#"{{"kinds":[{}],"schema":"pigloros.resident-memory-codes.v1"}}"#,
        kinds.join(",")
    )
}

/// One memory kind with `trigger`.
fn triggered(trigger: &str) -> String {
    memory_json(&[kind_json(1, "kind", 0, 1, trigger)])
}

#[test]
fn a_trigger_names_an_act_or_fact_that_can_be_seen() {
    for (event, code, role, topic, accepted) in [
        ("act", 0, "actor", "null", false),
        ("act", 1, "observer", "null", true),
        ("act", 7, "target", "65535", true),
        ("act", 8, "actor", "null", false),
        ("act", 2, "actor", "0", false),
        ("act", 2, "actor", "1", true),
        ("fact", 1, "target", "null", false),
        ("fact", 2, "target", "null", true),
        ("fact", 6, "observer", "null", true),
        ("fact", 7, "target", "null", false),
        ("fact", 2, "actor", "null", false),
        ("fact", 2, "target", "1", false),
        ("deed", 2, "target", "null", false),
        ("act", 2, "witness", "null", false),
    ] {
        let document = triggered(&trigger_json(code, event, role, topic));
        assert_check(memory, &document, accepted);
    }
    assert_check(
        memory,
        &triggered(r#"{"code":1,"event":"act","role":"actor"}"#),
        false,
    );
    let observed = triggered(&trigger_json(3, "fact", "observer", "null"));
    assert_eq!(
        memory_rules(observed.as_bytes()).map(|rules| rules.first().map(|rule| rule.trigger)),
        Ok(Some(ItemTriggerV1 {
            event: ItemEventV1::Fact,
            code: 3,
            role: ItemRoleV1::Observer,
            topic: None,
        }))
    );
}

#[test]
fn a_memory_kind_stays_within_its_bounds() {
    let trigger = trigger_json(1, "act", "actor", "null");
    for (reinforce, salience, accepted) in [
        (0, 1, true),
        (1_000_000, 1_000_000, true),
        (1_000_001, 1, false),
        (0, 0, false),
        (0, 1_000_001, false),
    ] {
        let kind = kind_json(1, "kind", reinforce, salience, &trigger);
        assert_check(memory, &memory_json(&[kind]), accepted);
    }
}

#[test]
fn codes_ascend_once_from_one_and_are_counted() {
    let trigger = trigger_json(1, "act", "actor", "null");
    let of = |codes: &[u16]| {
        let kinds: Vec<String> = codes
            .iter()
            .map(|&code| kind_json(code, "kind", 0, 1, &trigger))
            .collect();
        memory_json(&kinds)
    };
    let up_to = |last: u16| (1..=last).collect::<Vec<_>>();
    assert_check(memory, &of(&[]), false);
    assert_check(memory, &of(&[0, 1]), false);
    assert_check(memory, &of(&[1, 65_535]), true);
    assert_check(memory, &of(&[2, 2]), false);
    assert_check(memory, &of(&[2, 1]), false);
    assert_check(memory, &of(&up_to(64)), true);
    assert_check(memory, &of(&up_to(65)), false);
}

fn goal_json(code: u16, label: &str, progress: &[String], target: u32) -> String {
    format!(
        r#"{{"code":{code},"label":"{label}","progress":[{}],"target":{target}}}"#,
        progress.join(",")
    )
}

fn progress_json(delta: u16, code: u16) -> String {
    format!(r#"{{"code":{code},"delta":{delta},"event":"act","role":"actor","topic":null}}"#)
}

fn goals_json(goals: &[String]) -> String {
    format!(
        r#"{{"goals":[{}],"schema":"pigloros.resident-goals.v1"}}"#,
        goals.join(",")
    )
}

#[test]
fn a_goal_stays_within_its_bounds() {
    let step = progress_json(1, 1);
    let one = |progress: &[String], target| goals_json(&[goal_json(1, "goal", progress, target)]);
    for (rules, accepted) in [(0, false), (1, true), (8, true), (9, false)] {
        assert_check(goals, &one(&vec![step.clone(); rules], 1), accepted);
    }
    for (target, accepted) in [(0, false), (1, true), (1_000_000, true), (1_000_001, false)] {
        assert_check(goals, &one(std::slice::from_ref(&step), target), accepted);
    }
    for (delta, accepted) in [(0, false), (1, true), (1_000, true), (1_001, false)] {
        assert_check(goals, &one(&[progress_json(delta, 1)], 1), accepted);
    }
    assert_check(goals, &one(&[progress_json(1, 8)], 1), false);
    let numbered = |last: u16| {
        let all: Vec<String> = (1..=last)
            .map(|code| goal_json(code, "goal", std::slice::from_ref(&step), 1))
            .collect();
        goals_json(&all)
    };
    assert_check(goals, &numbered(0), false);
    assert_check(goals, &numbered(64), true);
    assert_check(goals, &numbered(65), false);
}

fn topics_json(labels: &[(u16, String)]) -> String {
    let topics: Vec<String> = labels
        .iter()
        .map(|(code, label)| format!(r#"{{"code":{code},"label":"{label}"}}"#))
        .collect();
    format!(
        r#"{{"schema":"pigloros.speech-topics.v1","topics":[{}]}}"#,
        topics.join(",")
    )
}

#[test]
fn a_topic_list_and_its_labels_are_bounded() {
    let numbered = |last: u16| {
        let all: Vec<_> = (1..=last).map(|code| (code, "topic".to_owned())).collect();
        topics_json(&all)
    };
    assert_check(topics, &numbered(0), false);
    assert_check(topics, &numbered(256), true);
    assert_check(topics, &numbered(257), false);
    for (label, accepted) in [
        (String::new(), false),
        ("x".repeat(64), true),
        ("x".repeat(65), false),
        ("é".repeat(32), true),
        ("é".repeat(33), false),
        ("two\\nlines".to_owned(), false),
        ("del\u{7f}".to_owned(), false),
    ] {
        assert_check(topics, &topics_json(&[(1, label)]), accepted);
    }
}

#[test]
fn a_label_with_a_control_character_is_refused_in_every_document() {
    let trigger = trigger_json(1, "act", "actor", "null");
    let kind = kind_json(1, "a\\tb", 0, 1, &trigger);
    assert_check(memory, &memory_json(&[kind]), false);
    let goal = goal_json(1, "a\\tb", &[progress_json(1, 1)], 1);
    assert_check(goals, &goals_json(&[goal]), false);
}

type Template = (u16, Option<u16>, String);

fn templates_json(language: &str, templates: &[Template]) -> String {
    let templates: Vec<String> = templates
        .iter()
        .map(|(act, topic, text)| {
            let topic = topic.map_or_else(|| "null".to_owned(), |code| code.to_string());
            format!(r#"{{"act":{act},"text":"{text}","topic":{topic}}}"#)
        })
        .collect();
    format!(
        r#"{{"language":"{language}","schema":"pigloros.speech-templates.v1","templates":[{}]}}"#,
        templates.join(",")
    )
}

/// One template without a topic for each act.
fn every_act() -> Vec<Template> {
    (1..=7).map(|act| (act, None, "hello".to_owned())).collect()
}

/// [`every_act`] with `changed` in place of the template of its act.
fn with_text(act: u16, text: &str) -> String {
    let mut templates = every_act();
    for template in &mut templates {
        if template.0 == act {
            text.clone_into(&mut template.2);
        }
    }
    templates_json("en", &templates)
}

/// [`every_act`] and `added`, in order.
fn with_templates(added: &[Template]) -> Vec<Template> {
    let mut templates = every_act();
    templates.extend_from_slice(added);
    templates.sort();
    templates
}

#[test]
fn a_template_text_holds_only_the_placeholders_of_its_act() {
    for (act, text, accepted) in [
        (2, "{actor}{target}{topic}", true),
        (1, "{actor} waves at {target}.", true),
        (1, "{topic}", false),
        (7, "{topic}", false),
        (6, "{topic}", true),
        (2, "{name}", false),
        (2, "{actor", false),
        (2, "actor}", false),
        (2, "{actor}}", false),
        (2, "{{actor}}", false),
        (2, "{}", false),
        (2, "", false),
    ] {
        assert_check(check_templates, &with_text(act, text), accepted);
    }
    assert_check(check_templates, &with_text(3, &"é".repeat(280)), true);
    assert_check(check_templates, &with_text(3, &"é".repeat(281)), false);
}

#[test]
fn templates_are_ordered_and_name_every_act() {
    let of = |templates: &[Template]| templates_json("en", templates);
    let added = |act, topic| with_templates(&[(act, Some(topic), "hello".to_owned())]);
    assert_check(check_templates, &of(&added(2, 1)), true);
    assert_check(check_templates, &of(&added(6, 65_535)), true);
    assert_check(check_templates, &of(&added(2, 0)), false);
    assert_check(check_templates, &of(&added(1, 1)), false);
    assert_check(check_templates, &of(&added(7, 1)), false);
    let mut unordered = added(2, 1);
    unordered.swap(1, 2);
    assert_check(check_templates, &of(&unordered), false);
    let mut repeated = every_act();
    repeated.insert(1, (1, None, "again".to_owned()));
    assert_check(check_templates, &of(&repeated), false);
    for act in [0, 8] {
        let templates = with_templates(&[(act, None, "hello".to_owned())]);
        assert_check(check_templates, &of(&templates), false);
    }
    for missing in 1..=7 {
        let mut templates = every_act();
        templates.retain(|template| template.0 != missing);
        assert_check(check_templates, &of(&templates), false);
    }
    // 7 templates without a topic and `count` of act 2 about one each.
    let counted = |count: u16| {
        let about: Vec<Template> = (1..=count)
            .map(|topic| (2, Some(topic), "hello".to_owned()))
            .collect();
        of(&with_templates(&about))
    };
    assert_check(check_templates, &counted(505), true);
    assert_check(check_templates, &counted(506), false);
}

#[test]
fn the_language_is_a_short_tag() {
    for (language, accepted) in [
        ("en", true),
        ("zh-Hant-TW", true),
        ("de-1996", true),
        ("abcdefgh-abcdefg", true),
        ("abcdefgh-abcdefgh", false),
        ("abcdefghi", false),
        ("", false),
        ("e1", false),
        ("en-", false),
        ("en_GB", false),
    ] {
        let document = templates_json(language, &every_act());
        assert_check(check_templates, &document, accepted);
    }
}

#[test]
fn a_document_holds_at_most_65536_bytes() {
    let last_text = |bytes: usize| "é".repeat(bytes / 2) + &"x".repeat(bytes % 2);
    // Act 2 about topics 1 to `count`, the last with a text of `bytes` bytes.
    let sized = |count: u16, bytes: usize| {
        let about: Vec<Template> = (1..=count)
            .map(|topic| {
                let text = if topic == count {
                    last_text(bytes)
                } else {
                    "x".repeat(280)
                };
                (2, Some(topic), text)
            })
            .collect();
        templates_json("en", &with_templates(&about))
    };
    let mut count = 1;
    while sized(count + 1, 1).len() <= MAX_DOCUMENT_BYTES {
        count += 1;
    }
    let bytes = MAX_DOCUMENT_BYTES - sized(count, 1).len() + 1;
    let largest = sized(count, bytes);
    assert_eq!(largest.len(), 65_536);
    assert_check(check_templates, &largest, true);
    assert_check(check_templates, &sized(count, bytes + 1), false);
}
