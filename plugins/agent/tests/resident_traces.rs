//! The plugin against the Python models, Tick by Tick: commit checks and
//! catalogues against the speech model, steps and state against the step model,
//! from the whole history and from the acts the host names alone.

include!("resident_support/shared.rs");
include!("resident_support/rooms.rs");

use pos_core::ids::EntityId;
use pos_plugin_agent::protocol::choice::SpeechKindV1;
use pos_plugin_agent::protocol::content::{ContentValueV1, ObservedItemV1};
use pos_plugin_agent::protocol::result::ModelNoActionV2;
use pos_plugin_agent::protocol::state::StateRecordV1;
use pos_plugin_agent::resident::act::{ResidentHistoryV1, SpeechActV1};
use pos_plugin_agent::resident::speech::{check_commit, resident_catalogue};
use pos_plugin_agent::resident::step::resident_step;
use pos_plugin_agent::resident::ResidentRoomV1;
use serde::Deserialize;

const RESIDENTS: [u8; 3] = [0xA0, 0xB0, 0xC0];
const SOCIETY: u8 = 0xD0;

/// Actor, target, kind, topic, named Tick and 0, 17 or 18.
type Commit = (usize, usize, u16, Option<u16>, Option<u64>, u8);

#[derive(Deserialize)]
struct Run {
    /// w, d, K, Q, W, cap, fade, memory and relationship limits.
    rules: [u64; 9],
    ticks: Vec<Line>,
    states: Vec<String>,
}

#[derive(Deserialize)]
struct Line {
    commits: Vec<Commit>,
    catalogues: Vec<String>,
    events: Vec<String>,
    fact: Option<i64>,
}

const fn kind_of(code: u16) -> SpeechKindV1 {
    match code {
        1 => SpeechKindV1::Greet,
        2 => SpeechKindV1::Ask,
        3 => SpeechKindV1::Tell,
        4 => SpeechKindV1::Offer,
        5 => SpeechKindV1::Accept,
        6 => SpeechKindV1::Refuse,
        _ => SpeechKindV1::Leave,
    }
}

fn room_of(values: [u64; 9]) -> ResidentRoomV1 {
    let [window, distance, goodbye, quiet, cap_window, cap, fade, memory, relationships] = values;
    let mut rules = rules();
    rules.act_window = window;
    rules.commit_distance = distance;
    rules.goodbye_ticks = goodbye;
    rules.quiet_ticks = quiet;
    rules.target_window = cap_window;
    rules.target_acts_max = usize::try_from(cap).test_ok();
    rules.fade_ticks = fade;
    rules.memory_max_entries = usize::try_from(memory).test_ok();
    rules.relationships_max = usize::try_from(relationships).test_ok();
    let mut room = room(rules);
    room.targets = RESIDENTS.map(id).into();
    room.memory_rules = memory_rules();
    room.goal_rules = goal_rules();
    room
}

fn history(resident: EntityId, acts: &[SpeechActV1]) -> ResidentHistoryV1 {
    ResidentHistoryV1::try_new(resident, &items_of(resident, acts)).test_ok()
}

/// The acts the host names for the resident of `state` at the step of `tick`.
fn named(
    room: &ResidentRoomV1,
    state: &StateRecordV1,
    acts: &[SpeechActV1],
    tick: u64,
) -> Vec<SpeechActV1> {
    let rules = &room.rules;
    let resident = state.fields().resident;
    let (window, distance) = (rules.act_window, rules.commit_distance);
    let horizon = state
        .fields()
        .horizon
        .unwrap_or_else(|| tick.saturating_sub(window + 1));
    let since = horizon.saturating_sub(3 * window + 2 * distance);
    let replies_since = horizon.saturating_sub(4 * window + 2 * distance);
    let own_since = tick.saturating_sub(
        (4 * window + 2 * distance)
            .max(rules.target_window)
            .max(rules.goodbye_ticks)
            .max(rules.quiet_ticks),
    );
    let mine: Vec<&SpeechActV1> = acts
        .iter()
        .filter(|act| act.actor == resident || act.target == resident)
        .collect();
    let keep = |act: &SpeechActV1| {
        let goodbye = act.kind == SpeechKindV1::Leave;
        let reply = matches!(act.kind, SpeechKindV1::Accept | SpeechKindV1::Refuse);
        // The latest goodbye between the two, or the latest other word to it.
        let stands = (goodbye || act.target == resident)
            && !mine.iter().any(|after| {
                after.tick > act.tick
                    && (after.kind == SpeechKindV1::Leave) == goodbye
                    && ((after.actor, after.target) == (act.actor, act.target)
                        || goodbye && (after.actor, after.target) == (act.target, act.actor))
            });
        stands
            || act.tick >= since
            || (act.actor == resident && act.tick >= own_since)
            || (act.target == resident && reply && act.tick >= replies_since)
    };
    mine.iter()
        .copied()
        .filter(|&act| {
            keep(act)
                || mine.iter().any(|answer| {
                    answer.tick >= since
                        && answer.names == Some(act.tick)
                        && (answer.actor, answer.target) == (act.target, act.actor)
                })
        })
        .copied()
        .collect()
}

fn commit(
    room: &ResidentRoomV1,
    states: &[StateRecordV1; 3],
    tick: u64,
    row: Commit,
    acts: &mut Vec<SpeechActV1>,
) {
    let (actor, target, kind, topic, names, expected) = row;
    let chosen = act(
        tick,
        id(RESIDENTS[actor]),
        id(RESIDENTS[target]),
        kind_of(kind),
        topic,
        names,
    );
    let checked = check_commit(room, &history(chosen.actor, acts), &chosen);
    let heard = named(room, &states[actor], acts, tick);
    let again = check_commit(room, &history(chosen.actor, &heard), &chosen);
    assert_eq!(again, checked, "{row:?} at Tick {tick}");
    let outcome = match checked {
        Ok(()) => 0,
        Err(ModelNoActionV2::TargetCap) => 17,
        Err(reason) => reason.code(),
    };
    assert_eq!(outcome, expected, "{row:?} at Tick {tick}");
    if outcome == 0 {
        acts.push(chosen);
    }
}

fn catalogue_line(
    room: &ResidentRoomV1,
    resident: EntityId,
    acts: &[SpeechActV1],
    tick: u64,
) -> String {
    let mut entries: Vec<String> = resident_catalogue(room, &history(resident, acts), tick)
        .iter()
        .filter_map(|entry| SpeechActV1::try_from_choice(tick, resident, entry).test_ok())
        .map(|offered| {
            let target = RESIDENTS
                .iter()
                .position(|&other| id(other) == offered.target)
                .test_ok();
            let topic = offered
                .topic
                .map_or_else(|| "-".to_owned(), |topic| topic.to_string());
            let names = offered
                .names
                .map_or_else(|| "-".to_owned(), |names| names.to_string());
            format!("{}:{target}:{topic}:{names}", offered.kind.code())
        })
        .collect();
    entries.sort();
    entries.join(" ")
}

fn step(
    room: &ResidentRoomV1,
    state: &mut StateRecordV1,
    tick: u64,
    acts: &[SpeechActV1],
    society: &[ObservedItemV1],
) -> String {
    let mut items = items_of(state.fields().resident, acts);
    items.extend_from_slice(society);
    let Some(event) = resident_step(room, state, tick, &items).test_ok() else {
        return "-".to_owned();
    };
    *state = event.apply(state).test_ok();
    blake3::hash(&event.encode()).to_hex().to_string()
}

fn replay(run: &Run) {
    let room = room_of(run.rules);
    let mut acts = Vec::new();
    let mut society = Vec::new();
    let mut states = RESIDENTS.map(|start| StateRecordV1::empty(id(start)));
    for (line, tick) in run.ticks.iter().zip(1_u64..) {
        for &row in &line.commits {
            commit(&room, &states, tick, row, &mut acts);
        }
        for (index, state) in states.iter_mut().enumerate() {
            let resident = state.fields().resident;
            let heard = named(&room, state, &acts, tick);
            let offered = catalogue_line(&room, resident, &acts, tick);
            assert_eq!(offered, line.catalogues[index], "{index} at Tick {tick}");
            let narrowed = catalogue_line(&room, resident, &heard, tick);
            assert_eq!(narrowed, offered, "{index} at Tick {tick}");
            let mut again = state.clone();
            let staged = step(&room, state, tick, &acts, &society);
            assert_eq!(staged, line.events[index], "{index} at Tick {tick}");
            let renamed = step(&room, &mut again, tick, &heard, &society);
            assert_eq!(renamed, staged, "{index} at Tick {tick}");
        }
        if let Some(value) = line.fact {
            society.push(ObservedItemV1::Fact {
                tick,
                entity: id(SOCIETY),
                kind: 2,
                value: ContentValueV1::Integer(value),
            });
        }
    }
    let last: Vec<String> = states.iter().map(|state| hex(&state.encode())).collect();
    assert_eq!(last, run.states);
}

#[test]
fn the_plugin_follows_both_models_through_every_run() {
    let runs: Vec<Run> =
        serde_json::from_str(include_str!("vectors/resident/traces.json")).test_ok();
    assert_eq!(runs.len(), 5);
    for run in &runs {
        replay(run);
    }
}
