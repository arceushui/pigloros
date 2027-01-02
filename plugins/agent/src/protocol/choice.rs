//! A model provider's choice, the response that carries it and the action it yields.

use super::content::{CatalogueEntryV1, ContentReferenceV1};
use super::wire::{canonical, record_start, Decoded, Fields};
use super::{derive_hash, write_bytes, write_uint, AgentDecisionError};
use ciborium::value::Value;

const RESPONSE_LIMIT: usize = 256;
const ACTION_LIMIT: usize = 512;
const MAX_CHOICE_VALUES: usize = 4;
pub(crate) const WAIT_ACT_KIND: u16 = 0;
const CERTAIN: u32 = 1 << 20;

const RESPONSE_MAGIC: [u8; 4] = *b"PDP1";
const ACTION_MAGIC: [u8; 4] = *b"PAA1";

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

    /// The act's name in act table version 1.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Greet => "speech.greet",
            Self::Ask => "speech.ask",
            Self::Tell => "speech.tell",
            Self::Offer => "speech.offer",
            Self::Accept => "speech.accept",
            Self::Refuse => "speech.refuse",
            Self::Leave => "speech.leave",
        }
    }

    /// The kind of `code`; `None` for `wait` and for a code the table lacks.
    #[must_use]
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.code() == code)
    }
}

/// A model's confidence in parts per 2^20; 0 means unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModelConfidenceV1(pub(super) u32);

impl TryFrom<u32> for ModelConfidenceV1 {
    type Error = AgentDecisionError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        (value <= CERTAIN)
            .then_some(Self(value))
            .ok_or(AgentDecisionError::InvalidConfidence)
    }
}

impl ModelConfidenceV1 {
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    pub(super) fn write(self, output: &mut Vec<u8>) {
        write_uint(output, u64::from(self.0));
    }

    pub(super) fn read(fields: &mut Fields) -> Decoded<Self> {
        fields.int::<u32>().and_then(Self::try_from)
    }
}

/// The chosen catalogue entry, exactly as the decision content offered it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelChoiceV1(CatalogueEntryV1);

impl ModelChoiceV1 {
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] for a stand-in
    /// target or reference, or more than 4 values.
    pub fn try_new(entry: CatalogueEntryV1) -> Result<Self, AgentDecisionError> {
        let ranked = [entry.act.target, entry.act.reference]
            .into_iter()
            .flatten()
            .any(|reference| matches!(reference, ContentReferenceV1::StandIn(_)));
        (!ranked && entry.act.arguments.len() <= MAX_CHOICE_VALUES)
            .then_some(Self(entry))
            .ok_or(AgentDecisionError::InconsistentModelRecord)
    }

    #[must_use]
    pub const fn entry(&self) -> &CatalogueEntryV1 {
        &self.0
    }

    pub(super) fn write(&self, output: &mut Vec<u8>) {
        self.0.write(output);
    }

    pub(super) fn read(value: Value) -> Decoded<Self> {
        CatalogueEntryV1::read(value).and_then(Self::try_new)
    }
}

/// `PDP1` version 2: what a model provider answers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProviderDecisionV2 {
    Answer {
        choice: ModelChoiceV1,
        confidence: ModelConfidenceV1,
    },
    /// The provider takes no action.
    NoAction,
}

impl ProviderDecisionV2 {
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Answer { choice, confidence } => {
                let mut output = record_start(5, RESPONSE_MAGIC, 2);
                write_uint(&mut output, 0);
                choice.write(&mut output);
                confidence.write(&mut output);
                output
            }
            Self::NoAction => {
                let mut output = record_start(3, RESPONSE_MAGIC, 2);
                write_uint(&mut output, 1);
                output
            }
        }
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical input or a choice or
    /// confidence out of bounds.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, RESPONSE_LIMIT)?;
        fields.header()?;
        let tag: u8 = fields.int()?;
        let decoded = if tag == 0 {
            Self::Answer {
                choice: fields.value().and_then(ModelChoiceV1::read)?,
                confidence: ModelConfidenceV1::read(&mut fields)?,
            }
        } else {
            Self::NoAction
        };
        canonical(input, decoded, Self::encode)
    }

    /// The response digest a decision record holds.
    #[must_use]
    pub fn response_digest(&self) -> [u8; 32] {
        derive_hash("pigloros.agent.response.v2", &self.encode())
    }
}

/// The fields of a `PAA1` version 2 action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentActionFieldsV2 {
    pub choice: ModelChoiceV1,
    pub confidence: ModelConfidenceV1,
    pub driver_tick: u64,
    pub catalogue_hash: [u8; 32],
    /// The `PDR2` hash.
    pub decision_record_hash: [u8; 32],
}

/// `PAA1` version 2: the payload of an `agent.action` a model chose.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentActionV2(AgentActionFieldsV2);

impl AgentActionV2 {
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] for the act
    /// `wait`, which yields no action.
    pub fn try_new(fields: AgentActionFieldsV2) -> Result<Self, AgentDecisionError> {
        (fields.choice.entry().act.kind != WAIT_ACT_KIND)
            .then_some(Self(fields))
            .ok_or(AgentDecisionError::InconsistentModelRecord)
    }

    #[must_use]
    pub const fn fields(&self) -> &AgentActionFieldsV2 {
        &self.0
    }

    /// The act's name; `None` for a kind that act table version 1 does not list.
    #[must_use]
    pub fn act_name(&self) -> Option<&'static str> {
        SpeechKindV1::from_code(self.0.choice.entry().act.kind).map(SpeechKindV1::name)
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let fields = &self.0;
        let mut output = record_start(7, ACTION_MAGIC, 2);
        fields.choice.write(&mut output);
        fields.confidence.write(&mut output);
        write_uint(&mut output, fields.driver_tick);
        write_bytes(&mut output, &fields.catalogue_hash);
        write_bytes(&mut output, &fields.decision_record_hash);
        output
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical or inconsistent input.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, ACTION_LIMIT)?;
        fields.header()?;
        let action = Self::try_new(AgentActionFieldsV2 {
            choice: fields.value().and_then(ModelChoiceV1::read)?,
            confidence: ModelConfidenceV1::read(&mut fields)?,
            driver_tick: fields.int()?,
            catalogue_hash: fields.bytes()?,
            decision_record_hash: fields.bytes()?,
        })?;
        canonical(input, action, Self::encode)
    }
}
