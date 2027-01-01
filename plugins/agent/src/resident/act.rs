//! The speech acts of act table version 1, and what passed between a resident
//! and one other participant.

use super::ResidentRoomV1;
use crate::protocol::choice::WAIT_ACT_KIND;
use crate::protocol::content::{
    CatalogueEntryV1, ContentActV1, ContentReferenceV1, ContentValueV1, ObservedItemV1,
};
use crate::protocol::AgentDecisionError;
use pos_core::ids::EntityId;

const INCONSISTENT: AgentDecisionError = AgentDecisionError::InconsistentModelRecord;

/// A kind of speech act, numbered as act table version 1 numbers it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpeechKindV1 {
    Greet = 1,
    Ask = 2,
    Tell = 3,
    Offer = 4,
    Accept = 5,
    Refuse = 6,
    Leave = 7,
}

impl SpeechKindV1 {
    const ALL: [Self; 7] = [
        Self::Greet,
        Self::Ask,
        Self::Tell,
        Self::Offer,
        Self::Accept,
        Self::Refuse,
        Self::Leave,
    ];

    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Whether an act of this kind is about a topic.
    const fn has_topic(self) -> bool {
        !matches!(self, Self::Greet | Self::Leave)
    }

    /// An answer names what it answers, a greeting or goodbye may name the one
    /// it returns, and nothing else names.
    const fn may_name(self, names: bool) -> bool {
        match self {
            Self::Accept | Self::Refuse => names,
            Self::Ask | Self::Tell | Self::Offer => !names,
            Self::Greet | Self::Leave => true,
        }
    }
}

/// One act from one participant to another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpeechActV1 {
    /// The Tick it was committed in.
    pub tick: u64,
    pub actor: EntityId,
    pub target: EntityId,
    pub kind: SpeechKindV1,
    pub topic: Option<u16>,
    /// The commit Tick of the act this one answers or returns.
    pub names: Option<u64>,
}

impl SpeechActV1 {
    /// Reads an act as it is written among observed and own acts, where the
    /// topic is the first argument.
    ///
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] for content that
    /// is no speech act.
    pub fn try_from_content(
        tick: u64,
        actor: EntityId,
        act: &ContentActV1,
    ) -> Result<Self, AgentDecisionError> {
        match act.arguments.as_slice() {
            [ContentValueV1::Code(topic), named @ ..] => {
                Self::assemble(tick, actor, act, Some(*topic), named)
            }
            named => Self::assemble(tick, actor, act, None, named),
        }
    }

    /// The act a catalogue entry says once committed at `tick`, `None` for
    /// `wait`.
    ///
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] for an entry
    /// that is no act of act table version 1.
    pub fn try_from_choice(
        tick: u64,
        actor: EntityId,
        entry: &CatalogueEntryV1,
    ) -> Result<Option<Self>, AgentDecisionError> {
        if entry.act.kind == WAIT_ACT_KIND {
            return Ok(None);
        }
        Self::assemble(tick, actor, &entry.act, entry.topic, &entry.act.arguments).map(Some)
    }

    fn assemble(
        tick: u64,
        actor: EntityId,
        act: &ContentActV1,
        topic: Option<u16>,
        named: &[ContentValueV1],
    ) -> Result<Self, AgentDecisionError> {
        let names = match named {
            [] => None,
            [ContentValueV1::Integer(at)] => Some(u64::try_from(*at).map_err(|_| INCONSISTENT)?),
            _ => return Err(INCONSISTENT),
        };
        let kind = SpeechKindV1::ALL
            .into_iter()
            .find(|kind| kind.code() == act.kind)
            .filter(|kind| kind.has_topic() == topic.is_some() && kind.may_name(names.is_some()));
        match (kind, act.target, act.reference) {
            (Some(kind), Some(ContentReferenceV1::Entity(target)), None) => Ok(Self {
                tick,
                actor,
                target,
                kind,
                topic,
                names,
            }),
            _ => Err(INCONSISTENT),
        }
    }

    fn content_with(&self, topic: Option<u16>) -> ContentActV1 {
        let named = self
            .names
            .map(|at| ContentValueV1::Integer(i64::try_from(at).unwrap_or(i64::MAX)));
        ContentActV1 {
            kind: self.kind.code(),
            target: Some(ContentReferenceV1::Entity(self.target)),
            reference: None,
            arguments: topic
                .map(ContentValueV1::Code)
                .into_iter()
                .chain(named)
                .collect(),
        }
    }

    /// The act as the item its target observes and its actor keeps.
    #[must_use]
    pub fn item(&self) -> ObservedItemV1 {
        ObservedItemV1::Act {
            tick: self.tick,
            actor: self.actor,
            act: self.content_with(self.topic),
            words: None,
        }
    }

    /// The act as a catalogue offers it, where the topic stands apart.
    #[must_use]
    pub fn catalogue_entry(&self) -> CatalogueEntryV1 {
        CatalogueEntryV1 {
            act: self.content_with(None),
            topic: self.topic,
        }
    }

    /// Whether the act starts something, which the cap counts.
    #[must_use]
    pub const fn starts(&self) -> bool {
        match self.kind {
            SpeechKindV1::Ask | SpeechKindV1::Tell | SpeechKindV1::Offer => true,
            SpeechKindV1::Greet => self.names.is_none(),
            SpeechKindV1::Accept | SpeechKindV1::Refuse | SpeechKindV1::Leave => false,
        }
    }
}

/// The acts a resident knows of: those aimed at it and its own.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidentHistoryV1 {
    resident: EntityId,
    /// Ascending by Tick, then actor.
    acts: Vec<SpeechActV1>,
}

impl ResidentHistoryV1 {
    /// Reads the acts among a resident's items; facts are left aside.
    ///
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] for an act that
    /// is no speech act, or one the resident neither did nor was the target of.
    pub fn try_new(
        resident: EntityId,
        items: &[ObservedItemV1],
    ) -> Result<Self, AgentDecisionError> {
        let mut acts = Vec::new();
        for item in items {
            if let ObservedItemV1::Act {
                tick, actor, act, ..
            } = item
            {
                let act = SpeechActV1::try_from_content(*tick, *actor, act)?;
                if act.actor != resident && act.target != resident {
                    return Err(INCONSISTENT);
                }
                acts.push(act);
            }
        }
        acts.sort_by_key(|act| (act.tick, act.actor));
        Ok(Self { resident, acts })
    }

    #[must_use]
    pub const fn resident(&self) -> EntityId {
        self.resident
    }

    /// The acts, ascending by Tick.
    #[must_use]
    pub fn acts(&self) -> &[SpeechActV1] {
        &self.acts
    }

    /// What passed between the resident and `other`.
    pub(super) fn dialogue<'a>(
        &'a self,
        room: &'a ResidentRoomV1,
        other: EntityId,
    ) -> Dialogue<'a> {
        let resident = self.resident;
        Dialogue {
            room,
            resident,
            other,
            acts: self
                .acts
                .iter()
                .filter(|act| {
                    (act.actor, act.target) == (resident, other)
                        || (act.actor, act.target) == (other, resident)
                })
                .collect(),
        }
    }
}

/// The acts between a resident and one other participant.
pub(super) struct Dialogue<'a> {
    pub(super) room: &'a ResidentRoomV1,
    pub(super) resident: EntityId,
    pub(super) other: EntityId,
    /// Ascending by Tick.
    acts: Vec<&'a SpeechActV1>,
}

impl<'a> Dialogue<'a> {
    pub(super) fn all(&self) -> &[&'a SpeechActV1] {
        &self.acts
    }

    /// The acts committed before `tick`.
    pub(super) fn before(&self, tick: u64) -> &[&'a SpeechActV1] {
        let end = self.acts.partition_point(|act| act.tick < tick);
        &self.acts[..end]
    }

    /// The acts `actor` committed before `tick`.
    pub(super) fn said(
        &self,
        tick: u64,
        actor: EntityId,
    ) -> impl DoubleEndedIterator<Item = &'a SpeechActV1> + use<'_, 'a> {
        self.before(tick)
            .iter()
            .copied()
            .filter(move |act| act.actor == actor)
    }

    /// The act `answer` names.
    pub(super) fn named(&self, answer: &SpeechActV1) -> Option<&'a SpeechActV1> {
        self.acts
            .iter()
            .copied()
            .find(|act| act.actor == answer.target && Some(act.tick) == answer.names)
    }

    /// Whether a goodbye passed between the two from `since` and before `tick`.
    pub(super) fn closed(&self, tick: u64, since: u64) -> bool {
        self.before(tick)
            .iter()
            .any(|act| act.kind == SpeechKindV1::Leave && act.tick >= since)
    }

    /// The Tick of the request that chose `act`; a person's act has none and
    /// counts by its commit Tick.
    pub(super) fn request_tick(&self, act: &SpeechActV1) -> u64 {
        let person = self.room.persons.contains(&act.actor);
        let distance = if person {
            0
        } else {
            self.room.rules.commit_distance
        };
        act.tick.saturating_sub(distance)
    }
}
