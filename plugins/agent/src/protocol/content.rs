//! `PCR1` and `SRC1`: the closed, Timeline-free content a model is given.
//!
//! Neither record has a field for a Timeline, a sequence number, an Event or a
//! digest, so equal authorized content gives equal bytes on every Timeline.

use super::model::ContentDigestsV1;
use super::wire::{
    bool_of, canonical, encoded, entity_of, int_of, keyed_domain_hash, record_start, text_of,
    write_bool, write_digests, write_entity, write_int, write_list, write_optional, Decoded,
    Fields,
};
use super::{decode_array, write_array, write_text, write_uint, AgentDecisionError};
use ciborium::value::Value;
use pos_core::ids::EntityId;
use std::{cmp::Reverse, collections::BTreeSet, iter};

const PROMPT_LIMIT: usize = 65_536;
const SPEECH_LIMIT: usize = 16_384;
const PROMPT_UTTERANCES: usize = 16;
const SPEECH_UTTERANCES: usize = 8;
const MAX_STAND_INS: usize = 1024;

const PROMPT_MAGIC: [u8; 4] = *b"PCR1";
const SPEECH_MAGIC: [u8; 4] = *b"SRC1";

const PROMPT_ROOT_DOMAIN: &[u8] = b"PiglorOS.PromptContent.v1\0";
const PROMPT_SECTION_DOMAIN: &[u8] = b"PiglorOS.PromptContent.Section.v1\0";
const SPEECH_ROOT_DOMAIN: &[u8] = b"PiglorOS.SpeechRenderContent.v1\0";
const SPEECH_SECTION_DOMAIN: &[u8] = b"PiglorOS.SpeechRenderContent.Section.v1\0";

/// The room's entities and the closed code sets a content record is checked against.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ContentRulesV1 {
    /// The entities of the room's population and participants.
    pub entities: BTreeSet<EntityId>,
    pub participant_kinds: BTreeSet<u16>,
    pub fact_kinds: BTreeSet<u16>,
    pub act_kinds: BTreeSet<u16>,
    pub memory_kinds: BTreeSet<u16>,
}

/// One row of the entity table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EntityEntryV1 {
    Named {
        entity: EntityId,
        kind: u16,
        display_name: String,
    },
    /// A person the record may not name, known only by rank and kind.
    StandIn { rank: u16, kind: u16 },
}

impl EntityEntryV1 {
    const fn kind(&self) -> u16 {
        match self {
            Self::Named { kind, .. } | Self::StandIn { kind, .. } => *kind,
        }
    }

    const fn entity(&self) -> Option<EntityId> {
        match self {
            Self::Named { entity, .. } => Some(*entity),
            Self::StandIn { .. } => None,
        }
    }

    const fn stand_in(&self) -> Option<(u16, u16)> {
        match self {
            Self::Named { .. } => None,
            Self::StandIn { rank, kind } => Some((*rank, *kind)),
        }
    }

    /// Named entities by identifier, then stand-ins by rank.
    const fn order(&self) -> (bool, Option<EntityId>, Option<(u16, u16)>) {
        (self.entity().is_none(), self.entity(), self.stand_in())
    }

    fn write(&self, output: &mut Vec<u8>) {
        match self {
            Self::Named {
                entity,
                kind,
                display_name,
            } => {
                write_array(output, 3);
                write_entity(output, *entity);
                write_uint(output, u64::from(*kind));
                write_text(output, display_name);
            }
            Self::StandIn { rank, kind } => {
                write_array(output, 2);
                write_uint(output, u64::from(*rank));
                write_uint(output, u64::from(*kind));
            }
        }
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        let first = fields.value()?;
        if first.is_bytes() {
            Ok(Self::Named {
                entity: entity_of(first)?,
                kind: fields.int()?,
                display_name: fields.text()?,
            })
        } else {
            Ok(Self::StandIn {
                rank: int_of(first)?,
                kind: fields.int()?,
            })
        }
    }
}

/// The target or typed reference of an act.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContentReferenceV1 {
    Entity(EntityId),
    /// A stand-in's rank; 0 is the unranked "a person".
    StandIn(u16),
}

impl ContentReferenceV1 {
    const fn is_entity(self) -> bool {
        matches!(self, Self::Entity(_))
    }

    const fn is_past(self) -> bool {
        matches!(self, Self::Entity(_) | Self::StandIn(0))
    }

    pub(crate) const fn entity(self) -> Option<EntityId> {
        match self {
            Self::Entity(entity) => Some(entity),
            Self::StandIn(_) => None,
        }
    }

    fn write(&self, output: &mut Vec<u8>) {
        match self {
            Self::Entity(entity) => write_entity(output, *entity),
            Self::StandIn(rank) => write_uint(output, u64::from(*rank)),
        }
    }

    fn read(value: Value) -> Decoded<Self> {
        if value.is_bytes() {
            entity_of(value).map(Self::Entity)
        } else {
            int_of(value).map(Self::StandIn)
        }
    }
}

/// A typed fact value or act argument.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContentValueV1 {
    Integer(i64),
    Boolean(bool),
    Code(u16),
    Entity(EntityId),
}

impl ContentValueV1 {
    pub(crate) const fn entity(self) -> Option<EntityId> {
        match self {
            Self::Entity(entity) => Some(entity),
            _ => None,
        }
    }

    pub(crate) const fn code(self) -> Option<u16> {
        match self {
            Self::Code(code) => Some(code),
            _ => None,
        }
    }

    /// The Tick an integer names, as an answer's argument does.
    fn named_tick(self) -> Option<u64> {
        match self {
            Self::Integer(value) => u64::try_from(value).ok(),
            _ => None,
        }
    }

    pub(super) fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 2);
        match self {
            Self::Integer(value) => {
                write_uint(output, 0);
                write_int(output, i128::from(*value));
            }
            Self::Boolean(value) => {
                write_uint(output, 1);
                write_bool(output, *value);
            }
            Self::Code(code) => {
                write_uint(output, 2);
                write_uint(output, u64::from(*code));
            }
            Self::Entity(entity) => {
                write_uint(output, 3);
                write_entity(output, *entity);
            }
        }
    }

    pub(super) fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        let tag: u8 = fields.int()?;
        match tag {
            0 => fields.int().map(Self::Integer),
            1 => fields.value().and_then(bool_of).map(Self::Boolean),
            2 => fields.int().map(Self::Code),
            _ => fields.entity().map(Self::Entity),
        }
    }
}

/// An act as content, never as an Event reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentActV1 {
    pub kind: u16,
    pub target: Option<ContentReferenceV1>,
    pub reference: Option<ContentReferenceV1>,
    pub arguments: Vec<ContentValueV1>,
}

impl ContentActV1 {
    fn references(&self) -> impl Iterator<Item = ContentReferenceV1> + use<> {
        self.target.into_iter().chain(self.reference)
    }

    fn entities(&self) -> impl Iterator<Item = EntityId> + '_ {
        let arguments = self.arguments.iter().copied();
        self.references()
            .filter_map(ContentReferenceV1::entity)
            .chain(arguments.filter_map(ContentValueV1::entity))
    }

    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 4);
        write_uint(output, u64::from(self.kind));
        write_optional(output, self.target.as_ref(), ContentReferenceV1::write);
        write_optional(output, self.reference.as_ref(), ContentReferenceV1::write);
        write_list(output, &self.arguments, ContentValueV1::write);
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            kind: fields.int()?,
            target: fields.optional(ContentReferenceV1::read)?,
            reference: fields.optional(ContentReferenceV1::read)?,
            arguments: fields.list(ContentValueV1::read)?,
        })
    }
}

/// An observed fact, act or heard utterance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObservedItemV1 {
    Fact {
        tick: u64,
        entity: EntityId,
        kind: u16,
        value: ContentValueV1,
    },
    /// An utterance is an act with its words.
    Act {
        tick: u64,
        actor: EntityId,
        act: ContentActV1,
        words: Option<String>,
    },
}

impl ObservedItemV1 {
    pub(crate) const fn tick(&self) -> u64 {
        match self {
            Self::Fact { tick, .. } | Self::Act { tick, .. } => *tick,
        }
    }

    const fn actor_key(&self) -> EntityId {
        match self {
            Self::Fact { entity, .. } => *entity,
            Self::Act { actor, .. } => *actor,
        }
    }

    fn entities(&self) -> Vec<EntityId> {
        match self {
            Self::Fact { entity, value, .. } => [Some(*entity), value.entity()]
                .into_iter()
                .flatten()
                .collect(),
            Self::Act { actor, act, .. } => iter::once(*actor).chain(act.entities()).collect(),
        }
    }

    /// Whether it is an act, or an utterance, that `named` leaves out.
    fn is_unnamed_act(&self, named: &BTreeSet<(EntityId, u64)>) -> bool {
        matches!(self, Self::Act { tick, actor, .. } if !named.contains(&(*actor, *tick)))
    }

    /// Items are ordered by Tick, actor key and content digest.
    pub(crate) fn order(&self) -> (u64, EntityId, [u8; 32]) {
        let digest = content_digest(&encoded(|output| self.write(output)));
        (self.tick(), self.actor_key(), digest)
    }

    const fn is_utterance(&self) -> bool {
        matches!(self, Self::Act { words: Some(_), .. })
    }

    const fn is_silent_act(&self) -> bool {
        matches!(self, Self::Act { words: None, .. })
    }

    fn is_known(&self, rules: &ContentRulesV1) -> bool {
        match self {
            Self::Fact { kind, .. } => rules.fact_kinds.contains(kind),
            Self::Act { act, .. } => acts_are_valid([act], rules, ContentReferenceV1::is_entity),
        }
    }

    fn write(&self, output: &mut Vec<u8>) {
        match self {
            Self::Fact {
                tick,
                entity,
                kind,
                value,
            } => {
                write_array(output, 5);
                write_uint(output, 0);
                write_uint(output, *tick);
                write_entity(output, *entity);
                write_uint(output, u64::from(*kind));
                value.write(output);
            }
            Self::Act {
                tick,
                actor,
                act,
                words,
            } => {
                write_array(output, 5);
                write_uint(output, 1);
                write_uint(output, *tick);
                write_entity(output, *actor);
                act.write(output);
                write_optional(output, words.as_deref(), |words, output| {
                    write_text(output, words);
                });
            }
        }
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        let tag: u8 = fields.int()?;
        if tag == 0 {
            Ok(Self::Fact {
                tick: fields.int()?,
                entity: fields.entity()?,
                kind: fields.int()?,
                value: fields.value().and_then(ContentValueV1::read)?,
            })
        } else {
            Ok(Self::Act {
                tick: fields.int()?,
                actor: fields.entity()?,
                act: fields.value().and_then(ContentActV1::read)?,
                words: fields.optional(text_of)?,
            })
        }
    }
}

/// The observations section.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentObservationsV1 {
    pub entities: Vec<EntityEntryV1>,
    pub observed: Vec<ObservedItemV1>,
}

impl ContentObservationsV1 {
    /// Puts observed items in (Tick, actor key, content digest) order.
    fn sort(&mut self) {
        self.entities.sort_by_key(EntityEntryV1::order);
        self.observed.sort_by_cached_key(ObservedItemV1::order);
    }

    fn is_valid(
        &self,
        rules: &ContentRulesV1,
        rendered: Option<&ContentActV1>,
        utterances: usize,
    ) -> bool {
        table_is_valid(&self.entities, rules, rendered)
            && self.observed.iter().all(|item| item.is_known(rules))
            && self
                .observed
                .iter()
                .filter(|item| item.is_utterance())
                .count()
                <= utterances
    }

    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 2);
        write_list(output, &self.entities, EntityEntryV1::write);
        write_list(output, &self.observed, ObservedItemV1::write);
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            entities: fields.list(EntityEntryV1::read)?,
            observed: fields.list(ObservedItemV1::read)?,
        })
    }
}

/// A memory entry as content, with its integer retrieval score.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryEntryV1 {
    pub kind: u16,
    pub values: Vec<ContentValueV1>,
    pub score: i64,
}

impl MemoryEntryV1 {
    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 3);
        write_uint(output, u64::from(self.kind));
        write_list(output, &self.values, ContentValueV1::write);
        write_int(output, i128::from(self.score));
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            kind: fields.int()?,
            values: fields.list(ContentValueV1::read)?,
            score: fields.int()?,
        })
    }
}

/// An active goal and its progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GoalV1 {
    pub goal: u16,
    pub progress: i64,
}

impl GoalV1 {
    pub(super) fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 2);
        write_uint(output, u64::from(self.goal));
        write_int(output, i128::from(self.progress));
    }

    pub(super) fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            goal: fields.int()?,
            progress: fields.int()?,
        })
    }
}

/// A relationship and its integer scales.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelationshipV1 {
    pub entity: EntityId,
    pub familiarity: i64,
    pub trust: i64,
    pub affinity: i64,
}

impl RelationshipV1 {
    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 4);
        write_entity(output, self.entity);
        write_int(output, i128::from(self.familiarity));
        write_int(output, i128::from(self.trust));
        write_int(output, i128::from(self.affinity));
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            entity: fields.entity()?,
            familiarity: fields.int()?,
            trust: fields.int()?,
            affinity: fields.int()?,
        })
    }
}

/// The deciding resident's state section.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidentStateV1 {
    pub resident: EntityId,
    pub phase: u64,
    pub goals: Vec<GoalV1>,
    pub relationships: Vec<RelationshipV1>,
}

impl ResidentStateV1 {
    fn sort(&mut self) {
        self.goals.sort_by_key(|held| held.goal);
        self.relationships.sort_by_key(|held| held.entity);
    }

    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 4);
        write_entity(output, self.resident);
        write_uint(output, self.phase);
        write_list(output, &self.goals, GoalV1::write);
        write_list(output, &self.relationships, RelationshipV1::write);
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            resident: fields.entity()?,
            phase: fields.int()?,
            goals: fields.list(GoalV1::read)?,
            relationships: fields.list(RelationshipV1::read)?,
        })
    }
}

/// One offered catalogue entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogueEntryV1 {
    pub act: ContentActV1,
    pub topic: Option<u16>,
}

impl CatalogueEntryV1 {
    pub(super) fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 2);
        self.act.write(output);
        write_optional(output, self.topic, |topic, output| {
            write_uint(output, u64::from(topic));
        });
    }

    pub(super) fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            act: fields.value().and_then(ContentActV1::read)?,
            topic: fields.optional(int_of)?,
        })
    }
}

/// The acts a catalogue names, by who said each and when.
pub(crate) fn named_acts(catalogue: &[CatalogueEntryV1]) -> BTreeSet<(EntityId, u64)> {
    catalogue
        .iter()
        .filter_map(|entry| {
            let actor = entry.act.target.and_then(ContentReferenceV1::entity)?;
            let mut arguments = entry.act.arguments.iter().copied();
            let tick = arguments.find_map(ContentValueV1::named_tick)?;
            Some((actor, tick))
        })
        .collect()
}

/// One of the resident's own earlier acts, with the Tick it was committed in.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PastActV1 {
    /// Orders the act section and is not encoded.
    pub tick: u64,
    pub act: ContentActV1,
}

/// The five sections of a decision's content.
///
/// A record is built from [`PastActV1`] acts and holds them without their Ticks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PromptContentSectionsV1<A = ContentActV1> {
    pub observations: ContentObservationsV1,
    pub memory: Vec<MemoryEntryV1>,
    pub state: ResidentStateV1,
    pub catalogue: Vec<CatalogueEntryV1>,
    /// The resident's own recent acts.
    pub acts: Vec<A>,
}

impl PromptContentSectionsV1<PastActV1> {
    /// Puts the acts in (Tick, content digest) order and drops their Ticks.
    ///
    /// The resident is the actor of every one, so no actor key parts them.
    fn in_act_order(self) -> PromptContentSectionsV1 {
        let Self {
            observations,
            memory,
            state,
            catalogue,
            mut acts,
        } = self;
        acts.sort_by_cached_key(|past| {
            let digest = content_digest(&encoded(|output| past.act.write(output)));
            (past.tick, digest)
        });
        PromptContentSectionsV1 {
            observations,
            memory,
            state,
            catalogue,
            acts: acts.into_iter().map(|past| past.act).collect(),
        }
    }
}

impl PromptContentSectionsV1 {
    /// The resident and every entity a section names.
    fn mentioned(&self) -> BTreeSet<EntityId> {
        let observed = self.observations.observed.iter();
        let remembered = self.memory.iter().flat_map(|entry| &entry.values);
        let offered = self.catalogue.iter().map(|entry| &entry.act);
        observed
            .flat_map(ObservedItemV1::entities)
            .chain(remembered.copied().filter_map(ContentValueV1::entity))
            .chain(self.state.relationships.iter().map(|held| held.entity))
            .chain(offered.chain(&self.acts).flat_map(ContentActV1::entities))
            .chain(iter::once(self.state.resident))
            .collect()
    }

    /// Keeps in the entity table the entities still named, and the stand-ins.
    fn follow_entities(&mut self) {
        let mentioned = self.mentioned();
        self.observations.entities.retain(|entry| {
            entry
                .entity()
                .is_none_or(|entity| mentioned.contains(&entity))
        });
    }

    /// Takes out the memory entry with the lowest score, or with none left the
    /// oldest observed act that no catalogue entry names.
    fn drop_one(&mut self) -> bool {
        if self.memory.pop().is_none() {
            let named = named_acts(&self.catalogue);
            let observed = &self.observations.observed;
            let Some(oldest) = observed.iter().position(|item| item.is_unnamed_act(&named)) else {
                return false;
            };
            self.observations.observed.remove(oldest);
        }
        self.follow_entities();
        true
    }

    fn sort(&mut self) {
        self.observations.sort();
        sort_memory(&mut self.memory);
        self.state.sort();
        self.catalogue
            .sort_by_cached_key(|entry| encoded(|output| entry.write(output)));
    }

    fn encode_sections(&self) -> [Vec<u8>; 5] {
        [
            encoded(|output| self.observations.write(output)),
            encoded(|output| write_list(output, &self.memory, MemoryEntryV1::write)),
            encoded(|output| self.state.write(output)),
            encoded(|output| write_list(output, &self.catalogue, CatalogueEntryV1::write)),
            encoded(|output| write_list(output, &self.acts, ContentActV1::write)),
        ]
    }

    fn is_valid(&self, rules: &ContentRulesV1) -> bool {
        self.observations.is_valid(rules, None, PROMPT_UTTERANCES)
            && memory_is_valid(&self.memory, rules)
            && all_differ(&self.state.goals, |held| held.goal)
            && all_differ(&self.state.relationships, |held| held.entity)
            && self.catalogue.windows(2).all(|pair| pair[0] != pair[1])
            && acts_are_valid(
                self.catalogue.iter().map(|entry| &entry.act),
                rules,
                ContentReferenceV1::is_entity,
            )
            && acts_are_valid(&self.acts, rules, ContentReferenceV1::is_past)
    }
}

/// `PCR1`: a validated decision content record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PromptContentV1(PromptContentSectionsV1);

impl PromptContentV1 {
    /// Puts the sections in canonical order and checks the closed schema.
    ///
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InvalidPromptContent`] when the record
    /// breaks the schema or is over 65,536 bytes.
    pub fn try_new(
        sections: PromptContentSectionsV1<PastActV1>,
        rules: &ContentRulesV1,
    ) -> Result<Self, AgentDecisionError> {
        Self::checked(sections.in_act_order(), rules)
    }

    /// Builds a record that fits 65,536 bytes, dropping what does not.
    ///
    /// The entity table keeps the entities the sections name. Memory entries go
    /// first, lowest score first, and then the observed acts that no catalogue
    /// entry names, oldest first.
    ///
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InvalidPromptContent`] when the record
    /// breaks the schema or is still over 65,536 bytes with nothing left to
    /// drop.
    pub fn try_fitted(
        sections: PromptContentSectionsV1<PastActV1>,
        rules: &ContentRulesV1,
    ) -> Result<Self, AgentDecisionError> {
        let mut sections = sections.in_act_order();
        sections.sort();
        sections.follow_entities();
        let mut record = Self(sections);
        while record.encode().len() > PROMPT_LIMIT && record.0.drop_one() {}
        Self::checked(record.0, rules)
    }

    /// The record with one more item dropped, `None` where none may be.
    ///
    /// This is the one order of every drop: for 65,536 bytes, for a token bound
    /// and for rebuilding what an earlier request dropped.
    #[must_use]
    pub fn drop_next(&self) -> Option<Self> {
        let mut sections = self.0.clone();
        sections.drop_one().then_some(Self(sections))
    }

    /// Checks sections whose acts are already in order.
    fn checked(
        mut sections: PromptContentSectionsV1,
        rules: &ContentRulesV1,
    ) -> Result<Self, AgentDecisionError> {
        sections.sort();
        let valid = sections.is_valid(rules);
        let record = Self(sections);
        let entities = &record.0.observations.entities;
        (valid && lists_every_entity(&record.encode(), PROMPT_LIMIT, entities))
            .then_some(record)
            .ok_or(AgentDecisionError::InvalidPromptContent)
    }

    #[must_use]
    pub const fn sections(&self) -> &PromptContentSectionsV1 {
        &self.0
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = record_start(7, PROMPT_MAGIC, 1);
        output.extend(self.0.encode_sections().concat());
        output
    }

    /// The acts keep their wire order, which their bytes alone cannot check.
    ///
    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical input or a record that
    /// breaks the schema.
    pub fn decode(input: &[u8], rules: &ContentRulesV1) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, PROMPT_LIMIT)?;
        fields.header()?;
        let sections = PromptContentSectionsV1 {
            observations: fields.value().and_then(ContentObservationsV1::read)?,
            memory: fields.list(MemoryEntryV1::read)?,
            state: fields.value().and_then(ResidentStateV1::read)?,
            catalogue: fields.list(CatalogueEntryV1::read)?,
            acts: fields.list(ContentActV1::read)?,
        };
        canonical(input, Self::checked(sections, rules)?, Self::encode)
    }

    /// The keyed section digests and content root digest.
    #[must_use]
    pub fn digests(
        &self,
        provenance_key: &[u8; 32],
        section_keys: &[[u8; 32]; 5],
    ) -> ContentDigestsV1 {
        content_digests(
            &self.0.encode_sections(),
            (PROMPT_ROOT_DOMAIN, provenance_key),
            (PROMPT_SECTION_DOMAIN, section_keys),
        )
    }
}

/// The speaker's state section.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpeakerStateV1 {
    pub speaker: EntityId,
    pub phase: u64,
}

impl SpeakerStateV1 {
    fn write(self, output: &mut Vec<u8>) {
        write_array(output, 2);
        write_entity(output, self.speaker);
        write_uint(output, self.phase);
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            speaker: fields.entity()?,
            phase: fields.int()?,
        })
    }
}

/// The render's catalogue section.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpeechCatalogueV1 {
    pub topic: u16,
    /// The template that would otherwise render the act.
    pub template_id: String,
    pub language: String,
    pub length_cap: u16,
}

impl SpeechCatalogueV1 {
    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 4);
        write_uint(output, u64::from(self.topic));
        write_text(output, &self.template_id);
        write_text(output, &self.language);
        write_uint(output, u64::from(self.length_cap));
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            topic: fields.int()?,
            template_id: fields.text()?,
            language: fields.text()?,
            length_cap: fields.int()?,
        })
    }
}

/// The act being rendered.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenderedActV1 {
    pub topic: u16,
    pub act: ContentActV1,
}

impl RenderedActV1 {
    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 2);
        write_uint(output, u64::from(self.topic));
        self.act.write(output);
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            topic: fields.int()?,
            act: fields.value().and_then(ContentActV1::read)?,
        })
    }
}

/// The five sections of a render's content.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpeechRenderSectionsV1 {
    pub observations: ContentObservationsV1,
    pub memory: Vec<MemoryEntryV1>,
    pub state: SpeakerStateV1,
    pub catalogue: SpeechCatalogueV1,
    pub act: RenderedActV1,
}

impl SpeechRenderSectionsV1 {
    fn sort(&mut self) {
        self.observations.sort();
        sort_memory(&mut self.memory);
    }

    fn encode_sections(&self) -> [Vec<u8>; 5] {
        [
            encoded(|output| self.observations.write(output)),
            encoded(|output| write_list(output, &self.memory, MemoryEntryV1::write)),
            encoded(|output| self.state.write(output)),
            encoded(|output| self.catalogue.write(output)),
            encoded(|output| self.act.write(output)),
        ]
    }

    fn is_valid(&self, rules: &ContentRulesV1) -> bool {
        let entities = &self.observations.entities;
        let persons = entities.iter().filter_map(EntityEntryV1::stand_in).count();
        let ranked = |reference: ContentReferenceV1| match reference {
            ContentReferenceV1::Entity(_) => true,
            ContentReferenceV1::StandIn(rank) => usize::from(rank) <= persons,
        };
        let observed = &self.observations.observed;
        self.observations
            .is_valid(rules, Some(&self.act.act), SPEECH_UTTERANCES)
            && !observed.iter().any(ObservedItemV1::is_silent_act)
            && memory_is_valid(&self.memory, rules)
            && self.catalogue.topic == self.act.topic
            && acts_are_valid([&self.act.act], rules, ranked)
    }
}

/// `SRC1`: a validated render content record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpeechRenderContentV1(SpeechRenderSectionsV1);

impl SpeechRenderContentV1 {
    /// Puts the sections in canonical order and checks the closed schema.
    ///
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InvalidPromptContent`] when the record
    /// breaks the schema or is over 16,384 bytes.
    pub fn try_new(
        mut sections: SpeechRenderSectionsV1,
        rules: &ContentRulesV1,
    ) -> Result<Self, AgentDecisionError> {
        sections.sort();
        let valid = sections.is_valid(rules);
        let record = Self(sections);
        let entities = &record.0.observations.entities;
        (valid && lists_every_entity(&record.encode(), SPEECH_LIMIT, entities))
            .then_some(record)
            .ok_or(AgentDecisionError::InvalidPromptContent)
    }

    #[must_use]
    pub const fn sections(&self) -> &SpeechRenderSectionsV1 {
        &self.0
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut output = record_start(7, SPEECH_MAGIC, 1);
        output.extend(self.0.encode_sections().concat());
        output
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical input or a record that
    /// breaks the schema.
    pub fn decode(input: &[u8], rules: &ContentRulesV1) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, SPEECH_LIMIT)?;
        fields.header()?;
        let sections = SpeechRenderSectionsV1 {
            observations: fields.value().and_then(ContentObservationsV1::read)?,
            memory: fields.list(MemoryEntryV1::read)?,
            state: fields.value().and_then(SpeakerStateV1::read)?,
            catalogue: fields.value().and_then(SpeechCatalogueV1::read)?,
            act: fields.value().and_then(RenderedActV1::read)?,
        };
        canonical(input, Self::try_new(sections, rules)?, Self::encode)
    }

    /// The keyed section digests and content root digest.
    #[must_use]
    pub fn digests(
        &self,
        provenance_key: &[u8; 32],
        section_keys: &[[u8; 32]; 5],
    ) -> ContentDigestsV1 {
        content_digests(
            &self.0.encode_sections(),
            (SPEECH_ROOT_DOMAIN, provenance_key),
            (SPEECH_SECTION_DOMAIN, section_keys),
        )
    }
}

/// Whether no two neighbours of a sorted list share their key.
fn all_differ<T, K: PartialEq>(sorted: &[T], key: impl Fn(&T) -> K) -> bool {
    sorted.windows(2).all(|pair| key(&pair[0]) != key(&pair[1]))
}

/// Puts memory entries in retrieval order, best score first.
fn sort_memory(memory: &mut [MemoryEntryV1]) {
    memory.sort_by_cached_key(|entry| {
        let digest = content_digest(&encoded(|output| entry.write(output)));
        (Reverse(entry.score), digest)
    });
}

fn content_digest(bytes: &[u8]) -> [u8; 32] {
    blake3::hash(bytes).into()
}

/// Whether every entry has a known kind and holds only codes, entities and integers.
fn memory_is_valid(memory: &[MemoryEntryV1], rules: &ContentRulesV1) -> bool {
    memory.iter().all(|entry| {
        rules.memory_kinds.contains(&entry.kind)
            && !entry
                .values
                .iter()
                .any(|value| matches!(value, ContentValueV1::Boolean(_)))
    })
}

fn acts_are_valid<'a>(
    acts: impl IntoIterator<Item = &'a ContentActV1>,
    rules: &ContentRulesV1,
    allowed: impl Fn(ContentReferenceV1) -> bool,
) -> bool {
    acts.into_iter()
        .all(|act| rules.act_kinds.contains(&act.kind) && act.references().all(&allowed))
}

/// Where the rendered act first names the person of `rank`.
fn first_reference(rendered: Option<&ContentActV1>, rank: u16) -> usize {
    rendered
        .into_iter()
        .flat_map(ContentActV1::references)
        .position(|reference| reference == ContentReferenceV1::StandIn(rank))
        .unwrap_or(usize::MAX)
}

/// Checks a sorted entity table.
///
/// Kinds and named entities are known, no entity is listed twice, and ranks run
/// 1 to n ordered by kind, then by first reference in the rendered act.
fn table_is_valid(
    entries: &[EntityEntryV1],
    rules: &ContentRulesV1,
    rendered: Option<&ContentActV1>,
) -> bool {
    let named: Vec<EntityId> = entries.iter().filter_map(EntityEntryV1::entity).collect();
    let persons: Vec<(u16, u16)> = entries.iter().filter_map(EntityEntryV1::stand_in).collect();
    entries
        .iter()
        .all(|entry| rules.participant_kinds.contains(&entry.kind()))
        && named.iter().all(|entity| rules.entities.contains(entity))
        && all_differ(&named, |entity| *entity)
        && persons.len() <= MAX_STAND_INS
        && persons
            .iter()
            .zip(1_u16..)
            .all(|(&(rank, _), expected)| rank == expected)
        && persons.is_sorted_by_key(|&(rank, kind)| (kind, first_reference(rendered, rank)))
}

/// Whether the record is within `limit` and names no entity outside its table.
fn lists_every_entity(record: &[u8], limit: usize, entries: &[EntityEntryV1]) -> bool {
    let table: BTreeSet<Vec<u8>> = entries
        .iter()
        .filter_map(EntityEntryV1::entity)
        .map(|entity| entity.inner().to_bytes().to_vec())
        .collect();
    decode_array(record, limit)
        .is_ok_and(|values| values.iter().all(|value| is_listed(value, &table)))
}

/// The schema's only 16-byte strings are entity identifiers.
fn is_listed(value: &Value, table: &BTreeSet<Vec<u8>>) -> bool {
    match value {
        Value::Bytes(bytes) => bytes.len() != 16 || table.contains(bytes),
        Value::Array(items) => items.iter().all(|item| is_listed(item, table)),
        _ => true,
    }
}

/// Section digests keyed per section and the root keyed by the provenance key.
fn content_digests(
    sections: &[Vec<u8>; 5],
    (root_domain, root_key): (&[u8], &[u8; 32]),
    (section_domain, section_keys): (&[u8], &[[u8; 32]; 5]),
) -> ContentDigestsV1 {
    let digests = [0_u8, 1, 2, 3, 4].map(|code| {
        let index = usize::from(code);
        let bytes = [&[code][..], &sections[index]].concat();
        keyed_domain_hash(&section_keys[index], section_domain, &bytes)
    });
    let list = encoded(|output| write_digests(output, &digests));
    ContentDigestsV1 {
        root: keyed_domain_hash(root_key, root_domain, &list),
        sections: digests,
    }
}
