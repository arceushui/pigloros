//! The speech rules: the golden catalogue sections, the scenes the decision
//! text names, and the exact commit checks.

include!("resident_support/shared.rs");

use pos_core::ids::EntityId;
use pos_plugin_agent::protocol::choice::SpeechKindV1;
use pos_plugin_agent::protocol::content::{
    CatalogueEntryV1, ContentActV1, ContentObservationsV1, ContentReferenceV1, ContentRulesV1,
    ContentValueV1, EntityEntryV1, ObservedItemV1, PromptContentSectionsV1, PromptContentV1,
    ResidentStateV1,
};
use pos_plugin_agent::protocol::result::ModelNoActionV2;
use pos_plugin_agent::protocol::AgentDecisionError;
use pos_plugin_agent::resident::act::{ResidentHistoryV1, SpeechActV1};
use pos_plugin_agent::resident::speech::{check_commit, resident_catalogue};
use pos_plugin_agent::resident::ResidentRoomV1;
use SpeechKindV1::{Accept, Ask, Greet, Leave, Offer, Refuse, Tell};

const CLOSED: Result<(), ModelNoActionV2> = Err(ModelNoActionV2::ExchangeClosed);
const CAPPED: Result<(), ModelNoActionV2> = Err(ModelNoActionV2::TargetCap);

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

/// A room of two who may address each other on one topic.
fn pair() -> ResidentRoomV1 {
    let mut room = room(rules());
    room.targets = [a(), b()].into();
    room.speech_topics = [1].into();
    room
}

fn history(resident: EntityId, acts: &[SpeechActV1]) -> ResidentHistoryV1 {
    ResidentHistoryV1::try_new(resident, &items_of(resident, acts)).test_ok()
}

const fn name(kind: SpeechKindV1) -> &'static str {
    match kind {
        Greet => "greet",
        Ask => "ask",
        Tell => "tell",
        Offer => "offer",
        Accept => "accept",
        Refuse => "refuse",
        Leave => "leave",
    }
}

/// What `actor` may say to `other` at `tick`, as `kind` or `kind@named`.
fn offers(
    room: &ResidentRoomV1,
    acts: &[SpeechActV1],
    actor: EntityId,
    other: EntityId,
    tick: u64,
) -> Vec<String> {
    let mut offers: Vec<String> = resident_catalogue(room, &history(actor, acts), tick)
        .iter()
        .filter_map(|entry| SpeechActV1::try_from_choice(tick, actor, entry).test_ok())
        .filter(|offered| offered.target == other)
        .map(|offered| {
            let named = offered
                .names
                .map_or_else(String::new, |at| format!("@{at}"));
            format!("{}{named}", name(offered.kind))
        })
        .collect();
    offers.sort();
    offers
}

fn check(
    room: &ResidentRoomV1,
    acts: &[SpeechActV1],
    chosen: SpeechActV1,
) -> Result<(), ModelNoActionV2> {
    check_commit(room, &history(chosen.actor, acts), &chosen)
}

const STARTS: [&str; 4] = ["ask", "greet", "offer", "tell"];

fn section(catalogue: Vec<CatalogueEntryV1>) -> String {
    let people = [r(), a(), b()];
    let content_rules = ContentRulesV1 {
        entities: people.into(),
        participant_kinds: [2].into(),
        act_kinds: (0..=7).collect(),
        ..ContentRulesV1::default()
    };
    let entities = people
        .into_iter()
        .zip(1..)
        .map(|(entity, number): (_, u8)| EntityEntryV1::Named {
            entity,
            kind: 2,
            display_name: format!("agent {number}"),
        })
        .collect();
    let record = PromptContentV1::try_new(
        PromptContentSectionsV1 {
            observations: ContentObservationsV1 {
                entities,
                observed: Vec::new(),
            },
            memory: Vec::new(),
            state: ResidentStateV1 {
                resident: r(),
                phase: 0,
                goals: Vec::new(),
                relationships: Vec::new(),
            },
            catalogue,
            acts: Vec::new(),
        },
        &content_rules,
    )
    .test_ok();
    hex(&record.encode())
}

#[test]
fn the_catalogue_follows_a_talk_through_its_golden_sections() {
    let mut room = room(rules());
    room.targets = [r(), a(), b()].into();
    room.speech_topics = [1].into();
    let acts = [
        act(2, a(), r(), Ask, Some(1), None),
        act(4, r(), a(), Accept, Some(1), Some(2)),
        act(6, r(), a(), Leave, None, None),
        act(18, a(), r(), Greet, None, None),
    ];
    let history = history(r(), &acts);
    for (tick, entries) in [(1, 9), (3, 10), (5, 9), (7, 5), (19, 9)] {
        let catalogue = resident_catalogue(&room, &history, tick);
        assert_eq!(catalogue.len(), entries, "Tick {tick}");
        assert_eq!(section(catalogue), golden(&format!("catalogue_{tick}")));
    }
}

#[test]
fn a_cap_stops_what_is_started_and_nothing_else() {
    let room = pair();
    let mut acts = vec![
        act(1, a(), b(), Greet, None, None),
        act(2, a(), b(), Ask, Some(1), None),
        act(3, a(), b(), Tell, Some(1), None),
    ];
    assert_eq!(offers(&room, &acts, a(), b(), 60), Vec::<String>::new());
    assert_eq!(offers(&room, &acts, a(), b(), 61), STARTS);
    acts.push(act(4, b(), a(), Greet, None, None));
    acts.push(act(5, b(), a(), Offer, Some(1), None));
    // No goodbye while the question is waiting to be answered.
    assert_eq!(
        offers(&room, &acts, a(), b(), 6),
        ["accept@5", "greet@4", "refuse@5"]
    );
    assert_eq!(
        offers(&room, &acts, a(), b(), 8),
        ["accept@5", "greet@4", "leave", "refuse@5"]
    );
    for free in [
        act(8, a(), b(), Accept, Some(1), Some(5)),
        act(8, a(), b(), Refuse, Some(1), Some(5)),
        act(8, a(), b(), Greet, None, Some(4)),
        act(8, a(), b(), Leave, None, None),
    ] {
        assert_eq!(check(&room, &acts, free), Ok(()), "{free:?}");
    }
    let capped = act(8, a(), b(), Offer, Some(1), None);
    assert_eq!(check(&room, &acts, capped), CAPPED);
}

#[test]
fn the_cap_is_counted_again_at_commit_and_replies_are_not_counted() {
    let mut room = pair();
    room.rules.commit_distance = 2;
    let mut acts = vec![
        act(1, a(), b(), Greet, None, None),
        act(2, a(), b(), Tell, Some(1), None),
        act(3, a(), b(), Accept, Some(1), Some(1)),
        act(4, a(), b(), Greet, None, Some(1)),
        act(5, a(), b(), Leave, None, None),
    ];
    let first = act(30, a(), b(), Ask, Some(1), None);
    let second = act(31, a(), b(), Offer, Some(1), None);
    assert_eq!(check(&room, &acts, first), Ok(()));
    acts.push(first);
    assert_eq!(check(&room, &acts, second), CAPPED);
    room.rules.target_acts_max = 0;
    assert_eq!(offers(&room, &[], a(), b(), 30), Vec::<String>::new());
}

#[test]
fn an_offer_and_a_question_on_one_topic_are_both_answered() {
    let room = pair();
    let mut acts = vec![
        act(1, b(), a(), Offer, Some(1), None),
        act(2, b(), a(), Ask, Some(1), None),
    ];
    assert_eq!(
        offers(&room, &acts, a(), b(), 3),
        ["accept@2", "ask", "offer", "refuse@2", "tell"]
    );
    acts.push(act(4, a(), b(), Accept, Some(1), Some(2)));
    for (tick, listed) in [(5, true), (8, true), (9, false)] {
        let offered = offers(&room, &acts, a(), b(), tick);
        assert_eq!(offered.contains(&"accept@1".to_owned()), listed, "{tick}");
    }
}

#[test]
fn a_waiting_offer_is_not_made_again_before_it_can_be_answered() {
    let room = pair();
    let acts = [
        act(1, b(), a(), Offer, Some(1), None),
        act(2, b(), a(), Ask, Some(1), None),
        act(7, a(), b(), Accept, Some(1), Some(2)),
        act(9, a(), b(), Accept, Some(1), Some(1)),
    ];
    let offer = "offer".to_owned();
    for tick in 3..=14 {
        assert!(
            !offers(&room, &acts, b(), a(), tick).contains(&offer),
            "{tick}"
        );
    }
    assert!(offers(&room, &acts, b(), a(), 15).contains(&offer));
}

#[test]
fn an_offer_waiting_behind_an_open_question_is_not_made_again() {
    let room = pair();
    let acts = [
        act(1, b(), a(), Offer, Some(1), None),
        act(5, b(), a(), Ask, Some(1), None),
    ];
    let offer = "offer".to_owned();
    for tick in 6..=10 {
        assert!(
            !offers(&room, &acts, b(), a(), tick).contains(&offer),
            "{tick}"
        );
    }
    assert!(offers(&room, &acts, b(), a(), 11).contains(&offer));
}

#[test]
fn an_offer_does_not_wait_behind_a_question_asked_before_it() {
    let room = pair();
    let acts = [
        act(1, b(), a(), Ask, Some(1), None),
        act(2, b(), a(), Offer, Some(1), None),
        act(5, a(), b(), Accept, Some(1), Some(1)),
    ];
    let accept = "accept@2".to_owned();
    assert!(offers(&room, &acts, a(), b(), 6).contains(&accept));
    assert!(!offers(&room, &acts, a(), b(), 7).contains(&accept));
}

#[test]
fn a_talk_after_a_goodbye_takes_no_act_of_the_goodbyes_tick() {
    let room = pair();
    let leave = "leave".to_owned();
    let bye = act(5, a(), b(), Leave, None, None);
    let spoke = act(6, a(), b(), Tell, Some(1), None);
    let together = [bye, act(5, b(), a(), Ask, Some(1), None), spoke];
    assert!(!offers(&room, &together, a(), b(), 7).contains(&leave));
    let later = [bye, act(6, b(), a(), Ask, Some(1), None), spoke];
    assert!(offers(&room, &later, a(), b(), 7).contains(&leave));
}

#[test]
fn an_answer_ends_the_holding_back() {
    let room = pair();
    let acts = [
        act(3, a(), b(), Ask, Some(1), None),
        act(5, a(), b(), Leave, None, None),
        act(7, b(), a(), Accept, Some(1), Some(3)),
    ];
    assert_eq!(offers(&room, &acts, a(), b(), 8), ["offer", "tell"]);
}

#[test]
fn an_offer_whose_question_came_after_the_window_is_not_kept() {
    let room = pair();
    let acts = [
        act(1, b(), a(), Offer, Some(1), None),
        act(6, b(), a(), Ask, Some(1), None),
        act(7, a(), b(), Accept, Some(1), Some(6)),
    ];
    let offered = offers(&room, &acts, a(), b(), 8);
    assert!(!offered.iter().any(|entry| entry.starts_with("accept")));
}

#[test]
fn the_same_thing_waits_for_the_window_and_the_delay() {
    let room = pair();
    let mut acts = vec![act(1, a(), b(), Ask, Some(1), None)];
    assert!(!offers(&room, &acts, a(), b(), 6).contains(&"ask".to_owned()));
    assert!(offers(&room, &acts, a(), b(), 7).contains(&"ask".to_owned()));
    // Told no, the wait counts from the answer.
    acts.push(act(5, b(), a(), Refuse, Some(1), Some(1)));
    assert!(!offers(&room, &acts, a(), b(), 10).contains(&"ask".to_owned()));
    assert!(offers(&room, &acts, a(), b(), 11).contains(&"ask".to_owned()));
}

#[test]
fn one_answer_covers_a_question_asked_twice() {
    let room = pair();
    let mut acts = vec![
        act(1, b(), a(), Ask, Some(1), None),
        act(3, b(), a(), Ask, Some(1), None),
        act(4, a(), b(), Accept, Some(1), Some(3)),
    ];
    let offered = offers(&room, &acts, a(), b(), 5);
    assert!(!offered.iter().any(|entry| entry.starts_with("accept")));
    let again = act(5, a(), b(), Accept, Some(1), Some(1));
    assert_eq!(check(&room, &acts, again), CLOSED);
    acts.truncate(2);
    assert_eq!(check(&room, &acts, again), Ok(()));
}

#[test]
fn an_answer_has_no_place_after_a_goodbye_and_keeps_it_past_the_window() {
    let room = pair();
    let mut acts = vec![act(1, b(), a(), Ask, Some(1), None)];
    let late = act(40, a(), b(), Accept, Some(1), Some(1));
    assert_eq!(check(&room, &acts, late), Ok(()));
    let unseen = act(40, a(), b(), Accept, Some(1), Some(2));
    assert_eq!(check(&room, &acts, unseen), CLOSED);
    // A goodbye committed in the same Tick decides nothing.
    acts.push(act(40, b(), a(), Leave, None, None));
    assert_eq!(check(&room, &acts, late), Ok(()));
    acts.push(act(3, b(), a(), Leave, None, None));
    assert_eq!(check(&room, &acts, late), CLOSED);
}

#[test]
fn one_greeting_back_covers_every_greeting_before_it() {
    let room = pair();
    let mut acts = vec![
        act(1, a(), b(), Greet, None, None),
        act(3, a(), b(), Greet, None, None),
    ];
    assert!(offers(&room, &acts, b(), a(), 4).contains(&"greet@3".to_owned()));
    assert!(offers(&room, &acts, b(), a(), 7).contains(&"greet@3".to_owned()));
    // Greeted lately, the two are not apart until the quiet ticks have passed.
    for (tick, listed) in [(8, false), (13, false), (14, true)] {
        let offered = offers(&room, &acts, b(), a(), tick);
        assert_eq!(lists(&offered, "greet"), listed, "{tick}");
    }
    acts.push(act(4, b(), a(), Greet, None, Some(3)));
    assert!(!offers(&room, &acts, b(), a(), 5).contains(&"greet@3".to_owned()));
    let back = act(6, b(), a(), Greet, None, Some(3));
    assert_eq!(check(&room, &acts, back), CLOSED);
    acts.truncate(2);
    acts.push(act(3, b(), a(), Leave, None, None));
    assert_eq!(check(&room, &acts, back), CLOSED);
}

#[test]
fn crossed_greetings_are_not_said_again() {
    let mut room = pair();
    room.rules.commit_distance = 2;
    for other in [1, 3] {
        let acts = [
            act(1, a(), b(), Greet, None, None),
            act(other, b(), a(), Greet, None, None),
        ];
        assert_eq!(
            offers(&room, &acts, a(), b(), 4),
            ["ask", "leave", "offer", "tell"]
        );
        assert_eq!(
            offers(&room, &acts, b(), a(), 4),
            ["ask", "leave", "offer", "tell"]
        );
    }
    let acts = [
        act(3, b(), a(), Greet, None, None),
        act(4, a(), b(), Greet, None, None),
    ];
    let back = act(6, b(), a(), Greet, None, Some(4));
    assert_eq!(check(&room, &acts, back), CLOSED);
    // Said once the first could be heard, the second returns it.
    let first = [act(1, a(), b(), Greet, None, None)];
    assert!(offers(&room, &first, b(), a(), 2).contains(&"greet@1".to_owned()));
}

#[test]
fn a_goodbye_is_returned_once_and_ends_the_talk() {
    let room = pair();
    let mut acts = vec![
        act(1, a(), b(), Greet, None, None),
        act(3, b(), a(), Greet, None, Some(1)),
        act(5, a(), b(), Leave, None, None),
    ];
    assert_eq!(offers(&room, &acts, a(), b(), 6), Vec::<String>::new());
    assert!(offers(&room, &acts, b(), a(), 9).contains(&"leave@5".to_owned()));
    assert!(!offers(&room, &acts, b(), a(), 10).contains(&"leave@5".to_owned()));
    let back = act(7, b(), a(), Leave, None, Some(5));
    assert_eq!(check(&room, &acts, back), Ok(()));
    acts.push(back);
    assert_eq!(offers(&room, &acts, a(), b(), 8), Vec::<String>::new());
    assert!(!offers(&room, &acts, b(), a(), 8).contains(&"leave@5".to_owned()));
    assert_eq!(
        check(&room, &acts, act(9, b(), a(), Leave, None, Some(5))),
        CLOSED
    );
}

#[test]
fn two_who_say_goodbye_together_return_neither() {
    let room = pair();
    let acts = [
        act(1, a(), b(), Greet, None, None),
        act(3, b(), a(), Greet, None, Some(1)),
        act(5, a(), b(), Leave, None, None),
        act(5, b(), a(), Leave, None, None),
    ];
    assert_eq!(offers(&room, &acts, a(), b(), 6), Vec::<String>::new());
    assert_eq!(offers(&room, &acts, b(), a(), 6), Vec::<String>::new());
    // A goodbye still on its way is not said twice.
    let twice = act(6, a(), b(), Leave, None, None);
    assert_eq!(check(&room, &acts, twice), CLOSED);
    let later = act(7, a(), b(), Leave, None, None);
    assert_eq!(check(&room, &acts, later), Ok(()));
}

#[test]
fn a_goodbye_can_be_said_only_to_one_who_has_spoken_lately() {
    let room = pair();
    let talk = [
        act(1, a(), b(), Greet, None, None),
        act(3, b(), a(), Greet, None, Some(1)),
    ];
    let leave = "leave".to_owned();
    assert!(offers(&room, &talk, a(), b(), 7).contains(&leave));
    assert!(!offers(&room, &talk, a(), b(), 8).contains(&leave));
    let far_apart = [
        act(1, a(), b(), Tell, Some(1), None),
        act(7, b(), a(), Tell, Some(1), None),
    ];
    assert!(!offers(&room, &far_apart, a(), b(), 8).contains(&leave));
    // One met with silence can still say goodbye.
    let unanswered = [act(1, a(), b(), Ask, Some(1), None), far_apart[1]];
    assert!(offers(&room, &unanswered, a(), b(), 8).contains(&leave));
    let one_sided = [act(3, b(), a(), Tell, Some(1), None)];
    assert!(!offers(&room, &one_sided, a(), b(), 4).contains(&leave));
}

#[test]
fn a_goodbye_is_not_returned_to_one_who_has_started_talking_again() {
    let room = pair();
    let acts = [
        act(5, a(), b(), Leave, None, None),
        act(8, a(), b(), Greet, None, None),
    ];
    let offered = offers(&room, &acts, b(), a(), 9);
    assert!(!offered.contains(&"leave@5".to_owned()), "{offered:?}");
}

#[test]
fn only_what_was_chosen_after_the_goodbye_is_speaking_first() {
    let mut room = pair();
    room.rules.commit_distance = 2;
    let bye = act(5, a(), b(), Leave, None, None);
    let unheard = [bye, act(7, b(), a(), Greet, None, None)];
    assert_eq!(offers(&room, &unheard, a(), b(), 9), ["greet@7"]);
    let started = act(9, a(), b(), Ask, Some(1), None);
    assert_eq!(check(&room, &unheard, started), CLOSED);
    let heard = [bye, act(8, b(), a(), Greet, None, None)];
    assert_eq!(
        offers(&room, &heard, a(), b(), 9),
        ["ask", "greet@8", "offer", "tell"]
    );
    // A person's act was chosen when it was committed.
    room.persons = [b()].into();
    assert_eq!(
        offers(&room, &unheard, a(), b(), 9),
        ["ask", "greet@7", "offer", "tell"]
    );
    // Holding back ends after the goodbye ticks.
    assert_eq!(offers(&room, &[bye], a(), b(), 15), Vec::<String>::new());
    assert_eq!(offers(&room, &[bye], a(), b(), 16), STARTS);
}

#[test]
fn a_catalogue_entry_and_an_observed_item_say_the_same_act() {
    let accept = act(9, a(), b(), Accept, Some(3), Some(4));
    let entry = accept.catalogue_entry();
    assert_eq!(entry.topic, Some(3));
    assert_eq!(entry.act.arguments, [ContentValueV1::Integer(4)]);
    assert_eq!(
        SpeechActV1::try_from_choice(9, a(), &entry),
        Ok(Some(accept))
    );
    let content = ContentActV1 {
        kind: 5,
        target: Some(ContentReferenceV1::Entity(b())),
        reference: None,
        arguments: vec![ContentValueV1::Code(3), ContentValueV1::Integer(4)],
    };
    assert_eq!(SpeechActV1::try_from_content(9, a(), &content), Ok(accept));
    let item = ObservedItemV1::Act {
        tick: 9,
        actor: a(),
        act: content,
        words: None,
    };
    assert_eq!(accept.item(), item);
    let history = history(b(), &[accept]);
    assert_eq!((history.resident(), history.acts()), (b(), &[accept][..]));
}

#[test]
fn content_that_is_no_speech_act_is_refused() {
    let greet = act(1, a(), b(), Greet, None, None).catalogue_entry().act;
    let with = |change: fn(&mut ContentActV1)| {
        let mut content = greet.clone();
        change(&mut content);
        SpeechActV1::try_from_content(1, a(), &content)
    };
    let refused = Err(AgentDecisionError::InconsistentModelRecord);
    assert!(with(|_| ()).is_ok());
    assert_eq!(with(|act| act.kind = 8), refused);
    assert_eq!(with(|act| act.kind = 2), refused);
    assert_eq!(with(|act| act.kind = 5), refused);
    assert_eq!(with(|act| act.target = None), refused);
    assert_eq!(
        with(|act| act.target = Some(ContentReferenceV1::StandIn(1))),
        refused
    );
    assert_eq!(
        with(|act| act.reference = Some(ContentReferenceV1::StandIn(1))),
        refused
    );
    assert_eq!(
        with(|act| act.arguments = vec![ContentValueV1::Integer(-1)]),
        refused
    );
    assert_eq!(
        with(|act| act.arguments = vec![ContentValueV1::Boolean(true)]),
        refused
    );
    assert_eq!(
        with(|act| act.arguments = vec![ContentValueV1::Code(1)]),
        refused
    );
    let mut named_ask = act(1, a(), b(), Ask, Some(1), None).catalogue_entry();
    named_ask.act.arguments = vec![ContentValueV1::Integer(1)];
    assert_eq!(
        SpeechActV1::try_from_choice(1, a(), &named_ask),
        Err(AgentDecisionError::InconsistentModelRecord)
    );
}

#[test]
fn a_history_holds_only_what_a_resident_did_or_heard() {
    let others = act(1, a(), b(), Greet, None, None).item();
    assert_eq!(
        ResidentHistoryV1::try_new(r(), &[others]),
        Err(AgentDecisionError::InconsistentModelRecord)
    );
    let fact = ObservedItemV1::Fact {
        tick: 1,
        entity: a(),
        kind: 2,
        value: ContentValueV1::Integer(1),
    };
    let history = ResidentHistoryV1::try_new(r(), &[fact]).test_ok();
    assert_eq!(history.acts(), []);
}

#[test]
fn a_history_takes_one_act_by_one_participant_a_tick() {
    let refused = Err(AgentDecisionError::InconsistentModelRecord);
    let heard = [
        act(1, a(), r(), Greet, None, None),
        act(1, a(), r(), Ask, Some(1), None),
    ];
    let said = [
        act(1, r(), a(), Greet, None, None),
        act(1, r(), b(), Greet, None, None),
    ];
    for acts in [heard, said] {
        let items = items_of(r(), &acts);
        assert_eq!(ResidentHistoryV1::try_new(r(), &items), refused);
    }
}

#[test]
fn only_an_act_the_resident_could_have_chosen_commits() {
    let room = pair();
    let asked = [act(1, b(), a(), Ask, Some(1), None)];
    for chosen in [
        act(3, a(), b(), Accept, Some(1), None),
        act(3, a(), b(), Refuse, Some(1), None),
        act(3, a(), b(), Tell, Some(1), Some(1)),
        act(3, a(), b(), Tell, None, None),
        act(3, a(), b(), Greet, Some(1), None),
    ] {
        assert_eq!(check(&room, &asked, chosen), CLOSED, "{chosen:?}");
    }
    let told = act(3, a(), b(), Tell, Some(1), None);
    assert_eq!(check(&room, &asked, told), Ok(()));
    assert_eq!(check_commit(&room, &history(b(), &asked), &told), CLOSED);
}

/// The provisional range of the delay between a request and its commit.
const DELAYS: [u64; 4] = [1, 2, 4, 8];

fn delayed(distance: u64) -> ResidentRoomV1 {
    let mut room = pair();
    room.rules.commit_distance = distance;
    room
}

fn lists(offered: &[String], kind: &str) -> bool {
    offered.iter().any(|entry| entry.starts_with(kind))
}

#[test]
fn an_offer_and_a_question_are_both_answered_at_every_delay() {
    for d in DELAYS {
        let room = delayed(d);
        let offer = act(1, b(), a(), Offer, Some(1), None);
        let ask = act(2, b(), a(), Ask, Some(1), None);
        // Answered at once, or at the last Tick the question is listed.
        for chosen in [3, 6] {
            let both = [offer, ask];
            assert!(offers(&room, &both, a(), b(), chosen).contains(&"accept@2".to_owned()));
            let c = chosen + d;
            let first = act(c, a(), b(), Accept, Some(1), Some(2));
            assert_eq!(check(&room, &both, first), Ok(()), "{d}");
            let acts = [offer, ask, first];
            for (tick, listed) in [(c + 1, true), (c + 4, true), (c + 5, false)] {
                let offered = offers(&room, &acts, a(), b(), tick);
                assert_eq!(
                    offered.contains(&"accept@1".to_owned()),
                    listed,
                    "{d} {tick}"
                );
            }
            let second = act(c + 1 + d, a(), b(), Accept, Some(1), Some(1));
            assert_eq!(check(&room, &acts, second), Ok(()), "{d}");
        }
    }
}

#[test]
fn a_question_is_asked_again_only_after_the_window_and_the_delay() {
    let ask = "ask".to_owned();
    for d in DELAYS {
        let room = delayed(d);
        let asked = act(1, a(), b(), Ask, Some(1), None);
        let unanswered = [asked];
        assert!(!offers(&room, &unanswered, a(), b(), 5 + d).contains(&ask));
        assert!(offers(&room, &unanswered, a(), b(), 6 + d).contains(&ask));
        let no = 2 + d;
        let refused = [asked, act(no, b(), a(), Refuse, Some(1), Some(1))];
        assert!(!offers(&room, &refused, a(), b(), no + 4 + d).contains(&ask));
        assert!(offers(&room, &refused, a(), b(), no + 5 + d).contains(&ask));
    }
}

#[test]
fn news_and_a_goodbye_of_one_tick_both_commit_at_every_delay() {
    for d in DELAYS {
        let room = delayed(d);
        let told = act(1, b(), a(), Tell, Some(1), None);
        let news = act(2 + d, a(), b(), Tell, Some(1), None);
        let bye = act(2 + d, b(), a(), Leave, None, None);
        assert_eq!(check(&room, &[told, bye], news), Ok(()), "{d}");
        assert_eq!(check(&room, &[told, news], bye), Ok(()), "{d}");
        // A yes still lands, but no goodbye is said while waiting for one.
        let ask = act(1, b(), a(), Ask, Some(1), None);
        let yes = act(2 + d, a(), b(), Accept, Some(1), Some(1));
        assert_eq!(check(&room, &[ask, bye], yes), Ok(()), "{d}");
        assert_eq!(check(&room, &[ask, yes], bye), CLOSED, "{d}");
        // News chosen before the goodbye could be heard is not said.
        let first = act(5, a(), b(), Leave, None, None);
        let late = act(5 + d, b(), a(), Tell, Some(1), None);
        assert_eq!(check(&room, &[first], late), CLOSED, "{d}");
    }
}

#[test]
fn one_goodbye_is_returned_once_at_every_delay() {
    let named = "leave@5".to_owned();
    for d in DELAYS {
        let room = delayed(d);
        let bye = act(5, a(), b(), Leave, None, None);
        for (tick, listed) in [(6, true), (9, true), (10, false)] {
            let offered = offers(&room, &[bye], b(), a(), tick);
            assert_eq!(offered.contains(&named), listed, "{d} {tick}");
        }
        for chosen in [6, 9] {
            let back = act(chosen + d, b(), a(), Leave, None, Some(5));
            assert_eq!(check(&room, &[bye], back), Ok(()), "{d}");
            let acts = [bye, back];
            let next = chosen + d + 1;
            let again = act(next, b(), a(), Leave, None, Some(5));
            assert_eq!(check(&room, &acts, again), CLOSED, "{d}");
            assert_eq!(offers(&room, &acts, b(), a(), next), Vec::<String>::new());
            assert!(!lists(&offers(&room, &acts, a(), b(), next), "leave"));
        }
        let together = [bye, act(5, b(), a(), Leave, None, None)];
        assert_eq!(offers(&room, &together, a(), b(), 6), Vec::<String>::new());
        assert_eq!(offers(&room, &together, b(), a(), 6), Vec::<String>::new());
    }
}

#[test]
fn replies_name_what_they_answer_at_every_delay() {
    for d in DELAYS {
        let mut room = delayed(d);
        let asks = [
            act(1, b(), a(), Ask, Some(1), None),
            act(3, b(), a(), Ask, Some(1), None),
        ];
        let yes = act(4 + d, a(), b(), Accept, Some(1), Some(3));
        let answered = [asks[0], asks[1], yes];
        assert!(!lists(&offers(&room, &answered, a(), b(), 5 + d), "accept"));
        let older = act(5 + d, a(), b(), Accept, Some(1), Some(1));
        assert_eq!(check(&room, &answered, older), CLOSED, "{d}");
        let late = [
            act(1, b(), a(), Offer, Some(1), None),
            act(6, b(), a(), Ask, Some(1), None),
            act(7 + d, a(), b(), Accept, Some(1), Some(6)),
        ];
        assert!(!lists(&offers(&room, &late, a(), b(), 8 + d), "accept"));
        // At the cap, a greeting is still returned.
        room.rules.target_acts_max = 0;
        let greeting = [act(1, a(), b(), Greet, None, None)];
        assert_eq!(offers(&room, &greeting, b(), a(), 2), ["greet@1"]);
    }
}

#[test]
fn greetings_and_holding_back_follow_what_was_heard_at_every_delay() {
    for d in DELAYS {
        let room = delayed(d);
        let bye = act(5, a(), b(), Leave, None, None);
        let unheard = [bye, act(5 + d, b(), a(), Greet, None, None)];
        let only = format!("greet@{}", 5 + d);
        assert_eq!(offers(&room, &unheard, a(), b(), 6 + d), [only]);
        let again = [bye, act(6 + d, a(), b(), Greet, None, None)];
        assert!(!offers(&room, &again, b(), a(), 7 + d).contains(&"leave@5".to_owned()));
        let greeting = act(1, a(), b(), Greet, None, None);
        for apart in [0, d] {
            let crossed = [greeting, act(1 + apart, b(), a(), Greet, None, None)];
            assert!(!lists(&offers(&room, &crossed, a(), b(), 2 + d), "greet@"));
            assert!(!lists(&offers(&room, &crossed, b(), a(), 2 + d), "greet@"));
            let back = act(2 + 2 * d, a(), b(), Greet, None, Some(1 + apart));
            assert_eq!(check(&room, &crossed, back), CLOSED, "{d} {apart}");
        }
        assert!(offers(&room, &[greeting], b(), a(), 2).contains(&"greet@1".to_owned()));
        let returned = act(2 + d, b(), a(), Greet, None, Some(1));
        assert_eq!(check(&room, &[greeting], returned), Ok(()), "{d}");
    }
}

fn starts_something(offered: &[String]) -> bool {
    offered.iter().any(|entry| STARTS.contains(&entry.as_str()))
}

/// Hellos committed at Ticks 1 and 3, and then `more`.
fn after_hellos(more: &[SpeechActV1]) -> Vec<SpeechActV1> {
    let mut acts = vec![
        act(1, a(), b(), Greet, None, None),
        act(3, b(), a(), Greet, None, Some(1)),
    ];
    acts.extend_from_slice(more);
    acts
}

#[test]
fn neither_says_hello_again_until_they_have_been_apart() {
    let room = pair();
    let acts = after_hellos(&[]);
    for (one, other) in [(a(), b()), (b(), a())] {
        for (tick, listed) in [(13, false), (14, true)] {
            let offered = offers(&room, &acts, one, other, tick);
            assert_eq!(lists(&offered, "greet"), listed, "{tick}");
        }
    }
}

#[test]
fn a_goodbye_holds_both_back_from_the_latest_one() {
    let room = pair();
    let bye = act(5, a(), b(), Leave, None, None);
    for (returned, free) in [(7, 18), (10, 21)] {
        let acts = after_hellos(&[bye, act(returned, b(), a(), Leave, None, Some(5))]);
        for (one, other) in [(a(), b()), (b(), a())] {
            for (tick, listed) in [(free - 1, false), (free, true)] {
                let offered = offers(&room, &acts, one, other, tick);
                assert_eq!(starts_something(&offered), listed, "{returned} {tick}");
            }
        }
    }
}

#[test]
fn a_goodbye_holds_back_no_less_than_the_act_window() {
    let acts = after_hellos(&[act(5, a(), b(), Leave, None, None)]);
    for quiet_after_goodbye in [0, 1] {
        let mut room = pair();
        room.rules.goodbye_ticks = quiet_after_goodbye;
        for (one, other) in [(a(), b()), (b(), a())] {
            for (tick, listed) in [(9, false), (10, true)] {
                let offered = offers(&room, &acts, one, other, tick);
                assert_eq!(starts_something(&offered), listed, "{tick}");
            }
        }
    }
    let room = pair();
    for tick in 6..=9 {
        assert_eq!(offers(&room, &acts, b(), a(), tick), ["leave@5"], "{tick}");
    }
}

#[test]
fn one_met_with_silence_says_goodbye_after_giving_up() {
    let mut room = pair();
    room.speech_topics = [1, 2].into();
    let leave = "leave".to_owned();
    let listed = |acts: &[SpeechActV1], tick| offers(&room, acts, a(), b(), tick).contains(&leave);
    let early = after_hellos(&[act(5, a(), b(), Ask, Some(1), None)]);
    for (tick, expected) in (6..=10)
        .map(|tick| (tick, false))
        .chain((11..=14).map(|tick| (tick, true)))
        .chain([(15, false)])
    {
        assert_eq!(listed(&early, tick), expected, "{tick}");
    }
    let asked = act(9, a(), b(), Ask, Some(1), None);
    for first in [
        None,
        Some(act(5, a(), b(), Tell, Some(1), None)),
        Some(act(5, a(), b(), Ask, Some(2), None)),
    ] {
        let mut acts = after_hellos(&[asked]);
        acts.extend(first);
        for (tick, expected) in [(14, false), (15, true), (18, true), (19, false)] {
            assert_eq!(listed(&acts, tick), expected, "{first:?} {tick}");
        }
    }
}

#[test]
fn no_hello_is_started_while_an_answer_is_awaited() {
    let mut room = pair();
    room.rules.quiet_ticks = 1;
    let acts = after_hellos(&[act(5, a(), b(), Ask, Some(1), None)]);
    for tick in 6..=10 {
        let offered = offers(&room, &acts, a(), b(), tick);
        assert!(!lists(&offered, "greet"), "{tick}");
    }
    assert!(lists(&offers(&room, &acts, a(), b(), 11), "greet"));
}

#[test]
fn a_question_left_behind_an_answered_offer_is_still_given_up_on() {
    let mut room = delayed(8);
    room.rules.act_window = 16;
    room.rules.goodbye_ticks = 0;
    room.rules.quiet_ticks = 1;
    let acts = after_hellos(&[
        act(20, a(), b(), Ask, Some(1), None),
        act(36, a(), b(), Offer, Some(1), None),
        act(60, b(), a(), Accept, Some(1), Some(36)),
    ]);
    let leave = "leave".to_owned();
    for (tick, listed) in [(84, false), (85, true), (100, true), (101, false)] {
        let offered = offers(&room, &acts, a(), b(), tick);
        assert_eq!(offered.contains(&leave), listed, "{tick}");
    }
}

#[test]
fn only_silence_lets_a_talk_be_ended_late() {
    let mut room = delayed(4);
    let answered = [
        act(1, a(), b(), Ask, Some(1), None),
        act(5, b(), a(), Accept, Some(1), Some(1)),
    ];
    assert_eq!(offers(&room, &answered, a(), b(), 10), ["offer", "tell"]);
    // A question closed by the goodbye after it is not silence.
    room.persons = [b()].into();
    room.rules.act_window = 1;
    room.rules.goodbye_ticks = 0;
    let closed = [
        act(9, a(), b(), Ask, Some(1), None),
        act(10, b(), a(), Leave, None, None),
        act(11, b(), a(), Tell, Some(1), None),
        act(11, a(), b(), Tell, Some(1), None),
    ];
    assert_eq!(offers(&room, &closed, a(), b(), 15), ["ask", "offer"]);
}

#[test]
fn a_persons_goodbye_is_not_returned_once_they_speak_again() {
    let mut room = pair();
    room.persons = [b()].into();
    let acts = [
        act(5, b(), a(), Leave, None, None),
        act(6, b(), a(), Tell, Some(1), None),
    ];
    assert!(offers(&room, &acts, a(), b(), 6).contains(&"leave@5".to_owned()));
    assert_eq!(offers(&room, &acts, a(), b(), 7), ["ask", "offer", "tell"]);
    let back = act(7, a(), b(), Leave, None, Some(5));
    assert_eq!(check(&room, &acts, back), CLOSED);
    assert_eq!(check(&room, &acts[..1], back), Ok(()));
}

#[test]
fn a_goodbye_and_a_word_of_one_tick_leave_the_two_apart() {
    let mut room = pair();
    room.rules.quiet_ticks = 30;
    let acts = [
        act(5, a(), b(), Leave, None, None),
        act(5, b(), a(), Tell, Some(1), None),
    ];
    assert_eq!(offers(&room, &acts, a(), b(), 15), Vec::<String>::new());
    assert_eq!(offers(&room, &acts, a(), b(), 16), STARTS);
}

#[test]
fn what_was_said_since_the_choice_leaves_a_starting_act_no_place() {
    let mut room = delayed(8);
    room.rules.goodbye_ticks = 0;
    let bye = [act(11, b(), a(), Leave, None, None)];
    let chosen_with_it = act(19, a(), b(), Tell, Some(1), None);
    assert_eq!(check(&room, &bye, chosen_with_it), CLOSED);
    let chosen_after = act(20, a(), b(), Tell, Some(1), None);
    assert_eq!(check(&room, &bye, chosen_after), Ok(()));
    let room = pair();
    let hello = act(20, a(), b(), Greet, None, None);
    let news = [act(19, b(), a(), Tell, Some(1), None)];
    assert_eq!(check(&room, &news, hello), CLOSED);
    let reply = act(20, a(), b(), Tell, Some(1), None);
    assert_eq!(check(&room, &news, reply), Ok(()));
    let greeted = [act(19, b(), a(), Greet, None, None)];
    assert_eq!(check(&room, &greeted, hello), Ok(()));
    let earlier = [act(18, b(), a(), Tell, Some(1), None)];
    assert_eq!(check(&room, &earlier, hello), Ok(()));
}

/// A pair at `distance` where the second is a person if `person` is set.
fn pair_with(distance: u64, person: bool) -> ResidentRoomV1 {
    let mut room = delayed(distance);
    if person {
        room.persons.insert(b());
    }
    room
}

#[test]
fn an_answered_question_is_no_longer_waited_on() {
    let leave = "leave".to_owned();
    // The delay, the Tick of the yes, whether a person said it, the first bye.
    for (d, yes, person, first) in [
        (1, 14, false, 15),
        (2, 15, false, 16),
        (4, 17, false, 18),
        (4, 14, true, 15),
        (8, 14, true, 15),
    ] {
        let room = pair_with(d, person);
        let acts = after_hellos(&[
            act(12, a(), b(), Ask, Some(1), None),
            act(yes, b(), a(), Accept, Some(1), Some(12)),
        ]);
        for tick in 12..=first + 4 {
            let offered = offers(&room, &acts, a(), b(), tick);
            let listed = (first..first + 4).contains(&tick);
            assert_eq!(offered.contains(&leave), listed, "{d} {person} {tick}");
        }
    }
}

#[test]
fn a_goodbye_commits_once_the_question_is_answered_or_closed() {
    let room = delayed(4);
    let ask = act(12, a(), b(), Ask, Some(1), None);
    let bye = act(15, a(), b(), Leave, None, None);
    let answered = after_hellos(&[ask, act(14, b(), a(), Accept, Some(1), Some(12))]);
    assert_eq!(check(&room, &answered, bye), Ok(()));
    let closed = after_hellos(&[ask, act(13, b(), a(), Leave, None, None)]);
    assert_eq!(check(&room, &closed, bye), Ok(()));
    let unanswered = after_hellos(&[ask]);
    assert_eq!(check(&room, &unanswered, bye), CLOSED);
}

#[test]
fn a_hello_waits_on_no_answered_or_closed_question() {
    let ask = act(12, a(), b(), Ask, Some(1), None);
    // The Tick of the yes, whether a person said it, the first hello.
    for (yes, person, first) in [(14, true, 16), (21, false, 23)] {
        let mut room = pair_with(8, person);
        room.rules.quiet_ticks = 1;
        let acts = after_hellos(&[ask, act(yes, b(), a(), Accept, Some(1), Some(12))]);
        for (tick, listed) in [(first - 1, false), (first, true)] {
            let offered = offers(&room, &acts, a(), b(), tick);
            assert_eq!(lists(&offered, "greet"), listed, "{yes} {tick}");
        }
    }
    let mut room = pair_with(8, true);
    room.rules.quiet_ticks = 1;
    room.rules.act_window = 1;
    room.rules.goodbye_ticks = 0;
    let closed = after_hellos(&[ask, act(13, b(), a(), Leave, None, None)]);
    for (tick, listed) in [(14, false), (15, true)] {
        let offered = offers(&room, &closed, a(), b(), tick);
        assert_eq!(lists(&offered, "greet"), listed, "{tick}");
    }
}

#[test]
fn an_answer_does_not_cover_a_question_of_its_own_tick() {
    let room = pair_with(1, true);
    let acts = [
        act(1, a(), b(), Ask, Some(1), None),
        act(12, b(), a(), Accept, Some(1), Some(1)),
        act(12, a(), b(), Ask, Some(1), None),
    ];
    assert_eq!(
        offers(&room, &acts, b(), a(), 13),
        ["accept@12", "ask", "leave", "offer", "refuse@12", "tell"]
    );
}

#[test]
fn an_answered_question_does_not_wait_behind_an_open_offer() {
    let room = pair_with(1, true);
    let acts = [
        act(1, a(), b(), Ask, Some(1), None),
        act(2, b(), a(), Accept, Some(1), Some(1)),
        act(5, a(), b(), Offer, Some(1), None),
    ];
    for tick in 8..=10 {
        let offered = offers(&room, &acts, a(), b(), tick);
        assert_eq!(offered, ["ask", "tell"], "{tick}");
    }
}
