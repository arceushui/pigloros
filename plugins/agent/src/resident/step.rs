//! What a resident keeps: its step, the rules of its memory, goals and
//! friendships, and how they fade.

use super::act::{Dialogue, ResidentHistoryV1, SpeechActV1, SpeechKindV1};
use super::rules::ResidentRulesV1;
use super::ResidentRoomV1;
use crate::protocol::content::{
    ContentValueV1, GoalV1, MemoryEntryV1, ObservedItemV1, RelationshipV1, ResidentStateV1,
};
use crate::protocol::framing::resident_goal_rank;
use crate::protocol::state::{
    MemoryKeyV1, ResidentStateEventFieldsV1, ResidentStateEventV1, StateMemoryV1,
    StateRecordFieldsV1, StateRecordV1, StateRelationshipV1,
};
use crate::protocol::AgentDecisionError;
use pos_core::ids::EntityId;
use std::cmp::Reverse;
use std::collections::BTreeMap;

const MAX_SALIENCE: u32 = 1 << 30;
const MAX_CHANGED_MEMORY: usize = 16;
const FAMILIARITY_PER_ACT: i64 = 10;
const COOLING: i64 = -10;
const SCALE: i64 = 1000;

/// What kind of item a trigger reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemEventV1 {
    Act,
    Fact,
}

/// What the resident is to an item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemRoleV1 {
    Actor,
    Target,
    Observer,
}

/// Which items a memory or progress rule reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ItemTriggerV1 {
    pub event: ItemEventV1,
    /// An act kind or a fact kind.
    pub code: u16,
    pub role: ItemRoleV1,
    /// `None` for any topic.
    pub topic: Option<u16>,
}

impl ItemTriggerV1 {
    fn matches(self, seen: &Occurrence) -> bool {
        self.event == seen.event
            && self.code == seen.code
            && self.role == seen.role
            && self.topic.is_none_or(|topic| seen.topic == Some(topic))
    }
}

/// One kind of memory a room's residents keep.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryRuleV1 {
    pub code: u16,
    pub trigger: ItemTriggerV1,
    pub salience: u32,
    pub reinforce: u32,
}

/// One way a goal advances.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GoalProgressV1 {
    pub trigger: ItemTriggerV1,
    pub delta: u16,
}

/// One goal of a room's goal catalogue.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GoalRuleV1 {
    pub code: u16,
    pub progress: Vec<GoalProgressV1>,
    pub target: u32,
}

/// An item as the rules read it.
struct Occurrence {
    event: ItemEventV1,
    code: u16,
    role: ItemRoleV1,
    topic: Option<u16>,
    values: Vec<ContentValueV1>,
    tick: u64,
}

impl Occurrence {
    fn of_act(resident: EntityId, act: &SpeechActV1) -> Self {
        let parties = [act.actor, act.target].map(ContentValueV1::Entity);
        Self {
            event: ItemEventV1::Act,
            code: act.kind.code(),
            role: if act.actor == resident {
                ItemRoleV1::Actor
            } else {
                ItemRoleV1::Target
            },
            topic: act.topic,
            values: parties
                .into_iter()
                .chain(act.topic.map(ContentValueV1::Code))
                .collect(),
            tick: act.tick,
        }
    }

    /// A fact is about the resident or about somebody else.
    fn of_fact(
        resident: EntityId,
        tick: u64,
        entity: EntityId,
        kind: u16,
        value: ContentValueV1,
    ) -> Self {
        Self {
            event: ItemEventV1::Fact,
            code: kind,
            role: if entity == resident {
                ItemRoleV1::Target
            } else {
                ItemRoleV1::Observer
            },
            topic: None,
            values: vec![ContentValueV1::Entity(entity), value],
            tick,
        }
    }
}

/// The value `value`, last set at Tick `since`, reads as at `tick`: one point
/// nearer 0 for every `fade_ticks` in between.
#[must_use]
pub fn faded(value: i64, since: u64, tick: u64, fade_ticks: u64) -> i64 {
    let lost = tick.saturating_sub(since).checked_div(fade_ticks);
    let lost = i64::try_from(lost.unwrap_or(0)).unwrap_or(i64::MAX);
    value.signum() * value.saturating_abs().saturating_sub(lost).max(0)
}

/// Familiarity, trust and affinity as they read at `tick`.
fn read_at(held: &StateRelationshipV1, tick: u64, fade_ticks: u64) -> (i64, i64, i64) {
    let exchanged = held.exchanged.unwrap_or(held.heard);
    let closeness = |value: i16| faded(i64::from(value), exchanged, tick, fade_ticks);
    (
        faded(i64::from(held.familiarity), held.heard, tick, fade_ticks),
        closeness(held.trust),
        closeness(held.affinity),
    )
}

/// The trust and affinity an act brings once it counts.
const fn closeness(kind: SpeechKindV1) -> (i64, i64) {
    match kind {
        SpeechKindV1::Greet => (0, 5),
        SpeechKindV1::Ask | SpeechKindV1::Tell => (5, 0),
        SpeechKindV1::Offer => (10, 10),
        SpeechKindV1::Accept => (20, 20),
        SpeechKindV1::Refuse | SpeechKindV1::Leave => (0, 0),
    }
}

impl<'a> Dialogue<'a> {
    /// Whether `reply` was chosen in time to speak back to `said`, the latest
    /// thing its speaker had started by then.
    fn speaks_back(&self, said: &SpeechActV1, reply: &SpeechActV1) -> bool {
        let chosen = self.request_tick(reply);
        let window = self.room.rules.act_window;
        reply.names.is_none()
            && said.tick < chosen
            && chosen <= said.tick.saturating_add(window)
            && self
                .said(chosen, said.actor)
                .rfind(|act| act.starts())
                .is_some_and(|latest| latest.tick == said.tick)
    }

    /// Whether two greetings were each said before the other could be heard.
    fn crossed(&self, said: &SpeechActV1, reply: &SpeechActV1) -> bool {
        said.kind == SpeechKindV1::Greet
            && reply.kind == SpeechKindV1::Greet
            && reply.names.is_none()
            && said.tick.abs_diff(reply.tick) <= self.room.rules.commit_distance
    }

    /// The first act that responds to the starting act `said`.
    fn response(&self, said: &SpeechActV1) -> Option<&'a SpeechActV1> {
        self.all()
            .iter()
            .copied()
            .filter(|reply| reply.actor == said.target && reply.kind != SpeechKindV1::Leave)
            .find(|reply| {
                !self.closed(reply.tick, said.tick)
                    && (reply.names == Some(said.tick)
                        || self.speaks_back(said, reply)
                        || self.crossed(said, reply))
            })
    }

    /// The act at which `said` counts: its response, or of two crossed
    /// greetings the later, and the resident's own where they share a Tick.
    fn counted_at(&self, said: &'a SpeechActV1) -> Option<&'a SpeechActV1> {
        let order = |act: &SpeechActV1| (act.tick, act.actor == self.resident);
        self.response(said)
            .filter(|reply| reply.kind != SpeechKindV1::Refuse)
            .map(|reply| {
                if self.crossed(said, reply) && order(said) > order(reply) {
                    said
                } else {
                    reply
                }
            })
    }

    /// What `act` adds to the resident's trust in and affinity for the other.
    ///
    /// Closeness grows only when answered, and a no brings none: only the
    /// resident turned down on an offer cools.
    fn closeness_change(&self, act: &SpeechActV1) -> (i64, i64) {
        if act.kind == SpeechKindV1::Refuse {
            let turned_down = act.target == self.resident
                && self
                    .named(act)
                    .is_some_and(|item| item.kind == SpeechKindV1::Offer);
            return (0, if turned_down { COOLING } else { 0 });
        }
        let returns = act.kind == SpeechKindV1::Greet && act.names.is_some();
        let at_once = if returns || act.kind == SpeechKindV1::Accept {
            closeness(act.kind)
        } else {
            (0, 0)
        };
        self.all()
            .iter()
            .copied()
            .filter(|&said| said.starts() && self.counted_at(said) == Some(act))
            .map(|said| closeness(said.kind))
            .fold(at_once, |sum, value| (sum.0 + value.0, sum.1 + value.1))
    }
}

/// A resident's state while a step applies its items, without size limits.
struct Working {
    memory: BTreeMap<Vec<u8>, StateMemoryV1>,
    goals: BTreeMap<u16, i64>,
    relationships: BTreeMap<EntityId, StateRelationshipV1>,
}

/// A memory entry's score: salience first, then recency.
fn memory_score(entry: &StateMemoryV1) -> u64 {
    (u64::from(entry.salience) << 32) | (entry.tick & u64::from(u32::MAX))
}

/// A memory entry's place: the higher score first, then the lower key digest.
fn memory_order(key: &[u8], entry: &StateMemoryV1) -> (Reverse<u64>, [u8; 32]) {
    (Reverse(memory_score(entry)), blake3::hash(key).into())
}

impl Working {
    fn new(before: &StateRecordFieldsV1, assigned: Vec<u16>) -> Self {
        Self {
            memory: before
                .memory
                .iter()
                .map(|entry| (entry.key.encode(), entry.clone()))
                .collect(),
            goals: before
                .goals
                .iter()
                .map(|goal| (goal.goal, goal.progress))
                .chain(assigned.into_iter().map(|code| (code, 0)))
                .collect(),
            relationships: before
                .relationships
                .iter()
                .map(|held| (held.entity, *held))
                .collect(),
        }
    }

    /// Applies one item to memory and goals.
    fn record(&mut self, room: &ResidentRoomV1, seen: &Occurrence) {
        for rule in room
            .memory_rules
            .iter()
            .filter(|rule| rule.trigger.matches(seen))
        {
            let key = MemoryKeyV1 {
                kind: rule.code,
                values: seen.values.clone(),
            };
            let bytes = key.encode();
            let salience = self.memory.get(&bytes).map_or(rule.salience, |held| {
                held.salience.saturating_add(rule.reinforce)
            });
            let entry = StateMemoryV1 {
                key,
                salience: salience.min(MAX_SALIENCE),
                tick: seen.tick,
            };
            self.memory.insert(bytes, entry);
        }
        for (&code, progress) in &mut self.goals {
            for rule in room.goal_rules.iter().filter(|rule| rule.code == code) {
                for step in rule
                    .progress
                    .iter()
                    .filter(|step| step.trigger.matches(seen))
                {
                    *progress = progress
                        .saturating_add(i64::from(step.delta))
                        .min(i64::from(rule.target));
                }
            }
        }
    }

    /// Applies one act to the resident's view of the other party.
    fn relate(&mut self, dialogue: &Dialogue<'_>, act: &SpeechActV1) {
        let fade = dialogue.room.rules.fade_ticks;
        let (trust, affinity) = dialogue.closeness_change(act);
        let held = self
            .relationships
            .entry(dialogue.other)
            .or_insert(StateRelationshipV1 {
                entity: dialogue.other,
                familiarity: 0,
                trust: 0,
                affinity: 0,
                heard: act.tick,
                exchanged: None,
            });
        let (familiarity, held_trust, held_affinity) = read_at(held, act.tick, fade);
        let gained = if act.kind == SpeechKindV1::Leave {
            0
        } else {
            FAMILIARITY_PER_ACT
        };
        held.familiarity = u16::try_from((familiarity + gained).min(SCALE)).unwrap_or_default();
        held.heard = act.tick;
        // Trust and affinity are written back only with a Tick of their own,
        // so that no faded value is faded twice.
        if (trust, affinity) != (0, 0) {
            let scaled = |value: i64| i16::try_from(value.clamp(-SCALE, SCALE)).unwrap_or_default();
            held.trust = scaled(held_trust + trust);
            held.affinity = scaled(held_affinity + affinity);
            held.exchanged = Some(act.tick);
        }
    }

    /// Applies the act `actor` committed at `tick`, unless it is a person's.
    fn apply_act(
        &mut self,
        room: &ResidentRoomV1,
        history: &ResidentHistoryV1,
        tick: u64,
        actor: EntityId,
    ) {
        let resident = history.resident();
        let said = history.acts().iter().find(|act| {
            (act.tick, act.actor) == (tick, actor)
                && !room.persons.contains(&act.actor)
                && !room.persons.contains(&act.target)
        });
        if let Some(act) = said {
            let other = if act.actor == resident {
                act.target
            } else {
                act.actor
            };
            self.record(room, &Occurrence::of_act(resident, act));
            self.relate(&history.dialogue(room, other), act);
        }
    }

    /// The operations that take `before` to the bounded state.
    fn changes(
        self,
        rules: &ResidentRulesV1,
        before: &StateRecordFieldsV1,
        tick: u64,
    ) -> ResidentStateEventFieldsV1 {
        let held: BTreeMap<_, _> = before
            .memory
            .iter()
            .map(|entry| (entry.key.encode(), entry))
            .collect();
        let memory = bounded_memory(&held, self.memory, rules.memory_max_entries);
        let relationships = bounded_relationships(self.relationships, rules, tick);
        ResidentStateEventFieldsV1 {
            resident: before.resident,
            tick,
            removed_memory: before
                .memory
                .iter()
                .filter(|entry| !memory.contains_key(&entry.key.encode()))
                .map(|entry| entry.key.clone())
                .collect(),
            set_memory: memory
                .into_iter()
                .filter(|(key, entry)| held.get(key) != Some(&entry))
                .map(|(_, entry)| entry)
                .collect(),
            set_goals: self
                .goals
                .into_iter()
                .map(|(goal, progress)| GoalV1 { goal, progress })
                .filter(|goal| !before.goals.contains(goal))
                .collect(),
            removed_relationships: before
                .relationships
                .iter()
                .map(|old| old.entity)
                .filter(|&entity| relationships.iter().all(|kept| kept.entity != entity))
                .collect(),
            set_relationships: relationships
                .into_iter()
                .filter(|kept| !before.relationships.contains(kept))
                .collect(),
        }
    }
}

/// The held entries with the best of the changed ones, within `max`.
fn bounded_memory(
    held: &BTreeMap<Vec<u8>, &StateMemoryV1>,
    working: BTreeMap<Vec<u8>, StateMemoryV1>,
    max: usize,
) -> BTreeMap<Vec<u8>, StateMemoryV1> {
    let mut changed: Vec<_> = working
        .into_iter()
        .filter(|(key, entry)| held.get(key) != Some(&entry))
        .collect();
    changed.sort_by_cached_key(|(key, entry)| memory_order(key, entry));
    changed.truncate(MAX_CHANGED_MEMORY);
    let mut kept: BTreeMap<_, _> = held
        .iter()
        .map(|(key, &entry)| (key.clone(), entry.clone()))
        .collect();
    kept.extend(changed);
    let mut ranked: Vec<_> = kept.into_iter().collect();
    ranked.sort_by_cached_key(|(key, entry)| memory_order(key, entry));
    ranked.truncate(max);
    ranked.into_iter().collect()
}

/// The closest relationships within the limit, in entity order; closeness and
/// then familiarity are read as faded at `tick`.
fn bounded_relationships(
    working: BTreeMap<EntityId, StateRelationshipV1>,
    rules: &ResidentRulesV1,
    tick: u64,
) -> Vec<StateRelationshipV1> {
    let mut ranked: Vec<_> = working.into_values().collect();
    ranked.sort_by_cached_key(|held| {
        let (familiarity, trust, affinity) = read_at(held, tick, rules.fade_ticks);
        (
            Reverse((trust.abs() + affinity.abs(), familiarity)),
            held.entity,
        )
    });
    ranked.truncate(rules.relationships_max);
    ranked.sort_by_key(|held| held.entity);
    ranked
}

/// The goals a resident takes at its first step: those of the lowest rank.
fn first_goals(room: &ResidentRoomV1, before: &StateRecordFieldsV1) -> Vec<u16> {
    if before.horizon.is_some() || !before.goals.is_empty() {
        return Vec::new();
    }
    let mut codes: Vec<u16> = room.goal_rules.iter().map(|rule| rule.code).collect();
    codes.sort_by_cached_key(|&code| resident_goal_rank(before.resident, code));
    codes.truncate(room.rules.goals_max);
    codes
}

/// The resident's step at Tick `tick`: the state Event it stages, or `None`
/// where there is no new item and no goal to assign.
///
/// `items` are the facts and acts the resident is given, older ones included,
/// and its own acts. Those committed after the state's horizon and before
/// `tick` are applied; a first step reads the act window.
///
/// # Errors
///
/// Returns [`AgentDecisionError`] for an act that is not the resident's or no
/// speech act, or for an Event `RST1` cannot hold, such as one at Tick 0.
pub fn resident_step(
    room: &ResidentRoomV1,
    state: &StateRecordV1,
    tick: u64,
    items: &[ObservedItemV1],
) -> Result<Option<ResidentStateEventV1>, AgentDecisionError> {
    let before = state.fields();
    let resident = before.resident;
    let history = ResidentHistoryV1::try_new(resident, items)?;
    let first = before.horizon.map_or_else(
        || tick.saturating_sub(room.rules.act_window),
        |horizon| horizon.saturating_add(1),
    );
    let mut new: Vec<&ObservedItemV1> = items
        .iter()
        .filter(|item| (first..tick).contains(&item.tick()))
        .collect();
    let assigned = first_goals(room, before);
    if new.is_empty() && assigned.is_empty() {
        return Ok(None);
    }
    new.sort_by_cached_key(|item| item.order());
    let mut working = Working::new(before, assigned);
    for item in new {
        match item {
            ObservedItemV1::Fact {
                tick,
                entity,
                kind,
                value,
            } => {
                if !room.persons.contains(entity) {
                    let fact = Occurrence::of_fact(resident, *tick, *entity, *kind, *value);
                    working.record(room, &fact);
                }
            }
            ObservedItemV1::Act { tick, actor, .. } => {
                working.apply_act(room, &history, *tick, *actor);
            }
        }
    }
    ResidentStateEventV1::try_new(working.changes(&room.rules, before, tick)).map(Some)
}

/// The memory section of a resident's content: each entry with its score.
#[must_use]
pub fn prompt_memory(state: &StateRecordV1) -> Vec<MemoryEntryV1> {
    state
        .fields()
        .memory
        .iter()
        .map(|entry| MemoryEntryV1 {
            kind: entry.key.kind,
            values: entry.key.values.clone(),
            score: i64::try_from(memory_score(entry)).unwrap_or(i64::MAX),
        })
        .collect()
}

/// The state section of a resident's content as read at request Tick `tick`,
/// without the relationships that have faded to nothing.
#[must_use]
pub fn prompt_state(
    rules: &ResidentRulesV1,
    state: &StateRecordV1,
    phase: u64,
    tick: u64,
) -> ResidentStateV1 {
    let fields = state.fields();
    ResidentStateV1 {
        resident: fields.resident,
        phase,
        goals: fields.goals.clone(),
        relationships: fields
            .relationships
            .iter()
            .filter_map(|held| {
                let (familiarity, trust, affinity) = read_at(held, tick, rules.fade_ticks);
                ((familiarity, trust, affinity) != (0, 0, 0)).then_some(RelationshipV1 {
                    entity: held.entity,
                    familiarity,
                    trust,
                    affinity,
                })
            })
            .collect(),
    }
}
