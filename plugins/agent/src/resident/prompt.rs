//! What one resident's request shows the model.

use super::speech::resident_catalogue;
use super::step::{prompt_memory, prompt_state};
use super::{act::ResidentHistoryV1, ResidentRoomV1};
use crate::protocol::content::{
    named_acts, ContentObservationsV1, ContentRulesV1, EntityEntryV1, ObservedItemV1, PastActV1,
    PromptContentSectionsV1, PromptContentV1,
};
use crate::protocol::safety::{resident_may_take, AiParticipationPolicyV1};
use crate::protocol::state::StateRecordV1;
use crate::protocol::AgentDecisionError;
use pos_core::ids::EntityId;
use pos_runtime::{RoomParticipantKindV1, RoomParticipantV1};
use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};

const MAX_NUMBER: u32 = 999_999;

/// The participant kind's code in act table version 1.
const fn kind_code(kind: RoomParticipantKindV1) -> u16 {
    match kind {
        RoomParticipantKindV1::Persona => 1,
        RoomParticipantKindV1::Agent => 2,
        RoomParticipantKindV1::Society => 3,
        RoomParticipantKindV1::WorldBody => 4,
    }
}

/// The closed code sets a decision's content is checked against.
///
/// Participant, fact and act kinds are those of act table version 1; the memory
/// kinds are the room's.
#[must_use]
pub fn content_rules(entities: BTreeSet<EntityId>, memory_kinds: BTreeSet<u16>) -> ContentRulesV1 {
    ContentRulesV1 {
        entities,
        participant_kinds: (1..=4).collect(),
        // Kind 1, present, is reserved and never produced.
        fact_kinds: (2..=6).collect(),
        act_kinds: (0..=7).collect(),
        memory_kinds,
    }
}

/// What a participant is and what it is called for the room's life.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParticipantV1 {
    pub kind: RoomParticipantKindV1,
    pub display_name: String,
}

/// The name of the `number`th participant of a kind, `None` past 999,999.
#[must_use]
pub fn display_name(kind: RoomParticipantKindV1, number: u32) -> Option<String> {
    (number <= MAX_NUMBER).then(|| format!("{} {number}", kind.as_str()))
}

/// Names every participant a room's revisions have listed.
///
/// The revisions are given from the first to the bound one. Those one revision
/// lists first are numbered in entity id order, each after the last of its
/// kind, so that a name never changes and no number is used twice. A
/// participant past the last number has no name, so no content can hold it.
#[must_use]
pub fn participant_names<'a>(
    revisions: impl IntoIterator<Item = &'a [RoomParticipantV1]>,
) -> BTreeMap<EntityId, ParticipantV1> {
    let mut names = BTreeMap::new();
    let mut taken: BTreeMap<u16, u32> = BTreeMap::new();
    for revision in revisions {
        let mut listed: Vec<&RoomParticipantV1> = revision.iter().collect();
        listed.sort_by_key(|participant| participant.entity_id);
        for participant in listed {
            if let Entry::Vacant(unnamed) = names.entry(participant.entity_id) {
                let kind = participant.kind;
                let number = taken.entry(kind_code(kind)).or_default();
                *number += 1;
                if let Some(display_name) = display_name(kind, *number) {
                    unnamed.insert(ParticipantV1 { kind, display_name });
                }
            }
        }
    }
    names
}

/// What one resident's request at one Tick is built from.
#[derive(Clone, Copy, Debug)]
pub struct ResidentRequestV1<'a> {
    pub room: &'a ResidentRoomV1,
    /// Every participant the room's revisions have listed, with its name.
    pub participants: &'a BTreeMap<EntityId, ParticipantV1>,
    /// The AI participation policy in force, if there is one.
    pub policy: Option<&'a AiParticipationPolicyV1>,
    /// The resident's state after this Tick's step.
    pub state: &'a StateRecordV1,
    pub tick: u64,
    pub phase: u64,
}

/// The observed items and own acts that a request's content holds.
struct Shown {
    observed: Vec<ObservedItemV1>,
    acts: Vec<PastActV1>,
}

/// Picks from a resident's items what its content shows at `tick`.
///
/// Heard and own acts of the act window, every act that a catalogue entry
/// names, and of each society's fact the latest.
fn shown(
    resident: EntityId,
    tick: u64,
    window: u64,
    named: &BTreeSet<(EntityId, u64)>,
    items: &[ObservedItemV1],
) -> Shown {
    let since = tick.saturating_sub(window);
    let mut facts = BTreeMap::new();
    let mut observed = Vec::new();
    let mut acts = Vec::new();
    for item in items {
        match item {
            ObservedItemV1::Fact {
                tick: at,
                entity,
                kind,
                ..
            } => {
                // The later Tick wins, and in one Tick the one given last.
                let key = (*entity, *kind);
                let later = facts
                    .get(&key)
                    .is_none_or(|held: &&ObservedItemV1| held.tick() <= *at);
                if *at < tick && later {
                    facts.insert(key, item);
                }
            }
            ObservedItemV1::Act {
                tick: at,
                actor,
                act,
                ..
            } => {
                let recent = (since..tick).contains(at);
                if *actor == resident {
                    if recent {
                        acts.push(PastActV1 {
                            tick: *at,
                            act: act.clone(),
                        });
                    }
                } else if recent || named.contains(&(*actor, *at)) {
                    observed.push(item.clone());
                }
            }
        }
    }
    observed.extend(facts.into_values().cloned());
    Shown { observed, acts }
}

/// The content of the resident's request at `request.tick`, if it makes one.
///
/// `items` are the facts and acts the resident is given and its own acts, in
/// Timeline Order. `None` where only `wait` is left, which needs no request.
///
/// # Errors
///
/// Returns [`AgentDecisionError::InconsistentModelRecord`] for an act that is
/// not the resident's or no speech act, and
/// [`AgentDecisionError::InvalidPromptContent`] for content that breaks the
/// schema or cannot be made to fit.
pub fn resident_content(
    request: &ResidentRequestV1<'_>,
    items: &[ObservedItemV1],
) -> Result<Option<PromptContentV1>, AgentDecisionError> {
    let ResidentRequestV1 {
        room,
        participants,
        policy,
        state,
        tick,
        phase,
    } = *request;
    let resident = state.fields().resident;
    let history = ResidentHistoryV1::try_new(resident, items)?;
    let mut catalogue = resident_catalogue(room, &history, tick);
    catalogue.retain(|entry| resident_may_take(policy, entry.act.kind));
    if catalogue.len() == 1 {
        return Ok(None);
    }
    let named = named_acts(&catalogue);
    let Shown { observed, acts } = shown(resident, tick, room.rules.act_window, &named, items);
    let entities = participants
        .iter()
        .map(|(&entity, participant)| EntityEntryV1::Named {
            entity,
            kind: kind_code(participant.kind),
            display_name: participant.display_name.clone(),
        })
        .collect();
    let rules = content_rules(
        participants.keys().copied().collect(),
        room.memory_rules.iter().map(|rule| rule.code).collect(),
    );
    let sections = PromptContentSectionsV1 {
        observations: ContentObservationsV1 { entities, observed },
        memory: prompt_memory(state),
        state: prompt_state(&room.rules, state, phase, tick),
        catalogue,
        acts,
    };
    PromptContentV1::try_fitted(sections, &rules).map(Some)
}
