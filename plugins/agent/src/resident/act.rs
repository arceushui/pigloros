//! The speech acts of act table version 1 and a resident's history of them.

use super::ResidentRoomV1;
use crate::protocol::choice::{SpeechKindV1, WAIT_ACT_KIND};
use crate::protocol::content::{
    CatalogueEntryV1, ContentActV1, ContentReferenceV1, ContentValueV1, ObservedItemV1,
};
use crate::protocol::AgentDecisionError;
use pos_core::ids::EntityId;

const INCONSISTENT: AgentDecisionError = AgentDecisionError::InconsistentModelRecord;

impl SpeechKindV1 {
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
    /// Reads an act as it is written among observed and own acts.
    ///
    /// The topic, where there is one, is the first argument.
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
            [ContentValueV1::Code(topic), rest @ ..] => {
                Self::assemble(tick, actor, act, Some(*topic), rest)
            }
            rest => Self::assemble(tick, actor, act, None, rest),
        }
    }

    /// The act a catalogue entry says once committed, `None` for `wait`.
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
        rest: &[ContentValueV1],
    ) -> Result<Self, AgentDecisionError> {
        let names = match rest {
            [] => None,
            [ContentValueV1::Integer(at)] => Some(u64::try_from(*at).map_err(|_| INCONSISTENT)?),
            _ => return Err(INCONSISTENT),
        };
        match (SpeechKindV1::from_code(act.kind), act.target, act.reference) {
            (Some(kind), Some(ContentReferenceV1::Entity(target)), None) => {
                let said = Self {
                    tick,
                    actor,
                    target,
                    kind,
                    topic,
                    names,
                };
                said.is_well_formed().then_some(said).ok_or(INCONSISTENT)
            }
            _ => Err(INCONSISTENT),
        }
    }

    /// Whether the act has the topic and the name its kind allows.
    pub(super) const fn is_well_formed(&self) -> bool {
        self.kind.has_topic() == self.topic.is_some() && self.kind.may_name(self.names.is_some())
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
    /// is no speech act, one the resident neither did nor was the target of, or
    /// a second act by one participant in one Tick.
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
        // An answer names an act by its actor and Tick, so that names one act.
        acts.windows(2)
            .all(|pair| (pair[0].tick, pair[0].actor) != (pair[1].tick, pair[1].actor))
            .then_some(Self { resident, acts })
            .ok_or(INCONSISTENT)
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

    /// The Tick of the request that chose `act`.
    ///
    /// A person's act has no request and counts by its commit Tick.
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
