//! The labels of the codes a decision's content names.
//!
//! The content holds topics, goals and memory kinds as numbers. The labels say
//! what each stands for, in the words of the room.

use super::content::{ContentValueV1, ObservedItemV1, PromptContentSectionsV1, PromptContentV1};
use super::wire::{canonical, encoded, Decoded, Fields};
use super::{write_array, write_text, write_uint, AgentDecisionError};
use ciborium::value::Value;
use std::collections::{BTreeMap, BTreeSet};

const LABELS_LIMIT: usize = 26_888;
const MAX_LABEL_BYTES: usize = 64;

const INVALID: AgentDecisionError = AgentDecisionError::InvalidPromptContent;

/// Codes and their labels, ascending by code.
type Labels = BTreeMap<u16, String>;

/// A label is 1 to 64 bytes without control characters.
fn is_label(label: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&label.len()) && !label.chars().any(char::is_control)
}

/// The topics that the catalogue, the observed and own acts and memory name.
fn topics(sections: &PromptContentSectionsV1) -> BTreeSet<u16> {
    let observed = sections.observations.observed.iter();
    let heard = observed.filter_map(|item| match item {
        ObservedItemV1::Act { act, .. } => Some(act),
        ObservedItemV1::Fact { .. } => None,
    });
    let said = heard.chain(&sections.acts).flat_map(|act| &act.arguments);
    let remembered = sections.memory.iter().flat_map(|entry| &entry.values);
    let coded = said.chain(remembered).copied();
    let offered = sections.catalogue.iter().filter_map(|entry| entry.topic);
    offered
        .chain(coded.filter_map(ContentValueV1::code))
        .collect()
}

/// The label of each of `codes`, which `from` must hold.
fn picked(
    from: &Labels,
    codes: impl IntoIterator<Item = u16>,
) -> Result<Labels, AgentDecisionError> {
    codes
        .into_iter()
        .map(|code| {
            let label = from.get(&code).filter(|label| is_label(label));
            label.map(|label| (code, label.clone())).ok_or(INVALID)
        })
        .collect()
}

fn write_labels(output: &mut Vec<u8>, labels: &Labels) {
    write_array(output, labels.len());
    for (&code, label) in labels {
        write_array(output, 2);
        write_uint(output, u64::from(code));
        write_text(output, label);
    }
}

fn read_label(value: Value) -> Decoded<(u16, String)> {
    let mut fields = Fields::of(value)?;
    Ok((fields.int()?, fields.text()?))
}

fn read_labels(fields: &mut Fields) -> Decoded<Labels> {
    let labels: Labels = fields.list(read_label)?.into_iter().collect();
    labels
        .values()
        .all(|label| is_label(label))
        .then_some(labels)
        .ok_or(INVALID)
}

/// The labels of a room's codes, or of the codes one request names.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PromptLabelsV1 {
    pub topics: Labels,
    pub goals: Labels,
    pub memory_kinds: Labels,
}

impl PromptLabelsV1 {
    /// Picks from a room's labels those of exactly the codes `content` names.
    ///
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InvalidPromptContent`] for a code without
    /// a label of 1 to 64 bytes free of control characters.
    pub fn try_of(content: &PromptContentV1, room: &Self) -> Result<Self, AgentDecisionError> {
        let sections = content.sections();
        let goals = sections.state.goals.iter().map(|held| held.goal);
        let kinds = sections.memory.iter().map(|entry| entry.kind);
        Ok(Self {
            topics: picked(&room.topics, topics(sections))?,
            goals: picked(&room.goals, goals)?,
            memory_kinds: picked(&room.memory_kinds, kinds)?,
        })
    }

    /// Whether these hold exactly the codes `content` names.
    #[must_use]
    pub fn fits(&self, content: &PromptContentV1) -> bool {
        Self::try_of(content, self).is_ok_and(|named| named == *self)
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encoded(|output| {
            write_array(output, 3);
            write_labels(output, &self.topics);
            write_labels(output, &self.goals);
            write_labels(output, &self.memory_kinds);
        })
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical input, input over
    /// 26,888 bytes or a label out of bounds.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, LABELS_LIMIT)?;
        let labels = Self {
            topics: read_labels(&mut fields)?,
            goals: read_labels(&mut fields)?,
            memory_kinds: read_labels(&mut fields)?,
        };
        canonical(input, labels, Self::encode)
    }
}
