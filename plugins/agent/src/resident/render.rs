//! The canonical prompt of a decision.
//!
//! This file is the renderer that the render digest names: every word of a
//! prompt that is neither the template's nor a label of the room is written
//! here.

use crate::protocol::content::{
    CatalogueEntryV1, ContentActV1, ContentReferenceV1, ContentValueV1, EntityEntryV1,
    ObservedItemV1, PromptContentSectionsV1, PromptContentV1,
};
use crate::protocol::labels::PromptLabelsV1;
use crate::protocol::AgentDecisionError;
use pos_core::ids::EntityId;
use std::collections::BTreeMap;
use std::ops::Range;

const INVALID: AgentDecisionError = AgentDecisionError::InvalidPromptContent;
const MICRO: u64 = 1_000_000;
/// The acts by act kind.
const ACTS: [&str; 8] = [
    "do nothing",
    "greet",
    "ask",
    "tell news",
    "offer",
    "accept",
    "refuse",
    "say goodbye",
];
/// The facts by fact kind, from kind 2.
const FACTS: [&str; 5] = ["trust", "opinion", "economy", "culture", "polarization"];
/// The participant kinds by kind code, from code 1.
const KINDS: [&str; 4] = ["persona", "agent", "society", "world-body"];

/// The word of `code` in a table that starts at code `first`.
fn word(words: &[&'static str], code: u16, first: u16) -> Result<&'static str, AgentDecisionError> {
    code.checked_sub(first)
        .and_then(|at| words.get(usize::from(at)))
        .copied()
        .ok_or(INVALID)
}

/// Writes `text` as quoted data that cannot end its own quotation or line.
fn quoted(text: &str) -> String {
    let mut output = String::from('"');
    for character in text.chars() {
        if matches!(character, '"' | '\\') {
            output.push('\\');
        }
        output.push(if character.is_control() {
            ' '
        } else {
            character
        });
    }
    output.push('"');
    output
}

/// A value in millionths as a decimal number.
fn decimal(value: i64) -> String {
    let sign = if value < 0 { "-" } else { "" };
    let size = value.unsigned_abs();
    let text = format!("{sign}{}.{:06}", size / MICRO, size % MICRO);
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// A titled list, one line for each of `lines`.
fn section(title: &str, lines: impl IntoIterator<Item = String>) -> String {
    lines
        .into_iter()
        .fold(format!("\n{title}:\n"), |mut text, line| {
            text.push_str("- ");
            text.push_str(&line);
            text.push('\n');
            text
        })
}

/// The items of one step, each under its label of the pinned table.
fn listed(labels: &[String], items: &[String]) -> Result<String, AgentDecisionError> {
    let labels = labels.get(..items.len()).ok_or(INVALID)?;
    Ok(labels
        .iter()
        .zip(items)
        .fold(String::new(), |mut text, (label, item)| {
            text.push_str(label);
            text.push_str(") ");
            text.push_str(item);
            text.push('\n');
            text
        }))
}

/// The number of the list `body`, which is written once however often it is
/// named.
fn numbered(lists: &mut Vec<String>, body: String) -> usize {
    let held = lists.iter().position(|list| *list == body);
    1 + held.unwrap_or_else(|| {
        lists.push(body);
        lists.len() - 1
    })
}

/// The constant text of the pinned template around what the renderer writes.
#[derive(Clone, Copy, Debug)]
pub struct PromptTemplateV1<'a> {
    pub opening: &'a str,
    pub closing: &'a str,
}

/// A rendered decision prompt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalPromptV1 {
    text: String,
    listing: Range<usize>,
}

impl CanonicalPromptV1 {
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The listing of every act, target and topic offered, which has a token
    /// bound of its own.
    #[must_use]
    pub fn listing(&self) -> &str {
        &self.text[self.listing.clone()]
    }
}

/// One content record and its labels, with the words for its entities.
struct Writer<'a> {
    content: &'a PromptContentSectionsV1,
    labels: &'a PromptLabelsV1,
    names: BTreeMap<EntityId, &'a str>,
}

impl Writer<'_> {
    fn name(&self, entity: EntityId) -> &str {
        self.names.get(&entity).copied().unwrap_or_default()
    }

    /// An entity as a line says it, the resident being "you".
    fn who(&self, entity: EntityId) -> &str {
        if entity == self.content.state.resident {
            "you"
        } else {
            self.name(entity)
        }
    }

    /// A content record's only stand-in reference is the unranked one.
    fn party(&self, reference: ContentReferenceV1) -> &str {
        reference
            .entity()
            .map_or("a person", |entity| self.who(entity))
    }

    fn topic(&self, code: u16) -> String {
        let label = self.labels.topics.get(&code);
        quoted(label.map_or("", String::as_str))
    }

    fn value(&self, value: ContentValueV1) -> String {
        match value {
            ContentValueV1::Integer(number) => decimal(number),
            ContentValueV1::Boolean(truth) => truth.to_string(),
            ContentValueV1::Code(code) => self.topic(code),
            ContentValueV1::Entity(entity) => self.who(entity).to_owned(),
        }
    }

    /// An act's arguments: its topic and the Tick of the act it answers.
    fn details(&self, arguments: &[ContentValueV1]) -> String {
        arguments.iter().fold(String::new(), |mut text, &argument| {
            let detail = match argument {
                ContentValueV1::Code(code) => ["topic ", &self.topic(code)].concat(),
                ContentValueV1::Integer(at) => format!("answering the act of Tick {at}"),
                other => self.value(other),
            };
            text.push_str(", ");
            text.push_str(&detail);
            text
        })
    }

    fn act(&self, actor: &str, act: &ContentActV1) -> Result<String, AgentDecisionError> {
        let verb = word(&ACTS, act.kind, 0)?;
        let mut text = actor.to_owned();
        if let Some(target) = act.target {
            text.push_str(" -> ");
            text.push_str(self.party(target));
        }
        text.push_str(": ");
        text.push_str(verb);
        if let Some(reference) = act.reference {
            text.push_str(", about ");
            text.push_str(self.party(reference));
        }
        text.push_str(&self.details(&act.arguments));
        Ok(text)
    }

    fn observed(&self, item: &ObservedItemV1) -> Result<String, AgentDecisionError> {
        match item {
            // A fact is a society's value in millionths.
            ObservedItemV1::Fact {
                tick,
                entity,
                kind,
                value: ContentValueV1::Integer(value),
            } => {
                let fact = word(&FACTS, *kind, 2)?;
                let (entity, value) = (self.who(*entity), decimal(*value));
                Ok(format!("Tick {tick}, {entity}: {fact} {value}"))
            }
            ObservedItemV1::Fact { .. } => Err(INVALID),
            ObservedItemV1::Act {
                tick,
                actor,
                act,
                words,
            } => {
                let said = self.act(self.who(*actor), act)?;
                let words = words
                    .as_deref()
                    .map(|words| [", saying ", &quoted(words)].concat())
                    .unwrap_or_default();
                Ok(format!("Tick {tick}, {said}{words}"))
            }
        }
    }

    /// Who is in the room, apart from the resident.
    fn room(&self) -> Result<Vec<String>, AgentDecisionError> {
        let resident = self.content.state.resident;
        self.content
            .observations
            .entities
            .iter()
            .filter(|entry| !matches!(entry, EntityEntryV1::Named { entity, .. } if *entity == resident))
            .map(|entry| match entry {
                EntityEntryV1::Named { display_name, .. } => Ok(display_name.clone()),
                EntityEntryV1::StandIn { rank, kind } => {
                    word(&KINDS, *kind, 1).map(|kind| format!("Person {rank} ({kind})"))
                }
            })
            .collect()
    }

    fn remembered(&self) -> Vec<String> {
        let memory = self.content.memory.iter();
        memory
            .map(|entry| {
                let label = self.labels.memory_kinds.get(&entry.kind);
                let kind = quoted(label.map_or("", String::as_str));
                let values = entry.values.iter().map(|&value| self.value(value));
                format!("{kind}: {}", values.collect::<Vec<_>>().join(", "))
            })
            .collect()
    }

    fn goals(&self) -> Vec<String> {
        let goals = self.content.state.goals.iter();
        goals
            .map(|held| {
                let label = self.labels.goals.get(&held.goal);
                let goal = quoted(label.map_or("", String::as_str));
                format!("{goal}: progress {}", held.progress)
            })
            .collect()
    }

    fn relationships(&self) -> Vec<String> {
        let relationships = self.content.state.relationships.iter();
        relationships
            .map(|held| {
                format!(
                    "{}: familiarity {}, trust {}, affinity {}",
                    self.who(held.entity),
                    held.familiarity,
                    held.trust,
                    held.affinity
                )
            })
            .collect()
    }

    /// Everything before the listing of what can be done.
    fn situation(&self, tick: u64) -> Result<String, AgentDecisionError> {
        let observed = self
            .content
            .observations
            .observed
            .iter()
            .map(|item| self.observed(item))
            .collect::<Result<Vec<_>, _>>()?;
        let own = self
            .content
            .acts
            .iter()
            .map(|act| self.act("you", act))
            .collect::<Result<Vec<_>, _>>()?;
        let name = self.name(self.content.state.resident);
        Ok([
            format!("You are {name}. It is Tick {tick}.\n"),
            section("In the room", self.room()?),
            section("Your goals", self.goals()),
            section("How you stand with others", self.relationships()),
            section("What you remember, most important first", self.remembered()),
            section("What you noticed, oldest first", observed),
            section("What you did lately, oldest first", own),
        ]
        .concat())
    }

    /// One target of an act, with its topics where the act takes one.
    fn target(
        &self,
        entries: &[CatalogueEntryV1],
        labels: &[String],
        lists: &mut Vec<String>,
    ) -> Result<String, AgentDecisionError> {
        let first = &entries[0];
        let mut text = first
            .act
            .target
            .map_or("", |target| self.party(target))
            .to_owned();
        if first.topic.is_none() {
            text.push_str(&self.details(&first.act.arguments));
            return Ok(text);
        }
        let topics: Vec<String> = entries
            .iter()
            .map(|entry| {
                let mut topic = entry
                    .topic
                    .map_or_else(String::new, |code| self.topic(code));
                topic.push_str(&self.details(&entry.act.arguments));
                topic
            })
            .collect();
        let number = numbered(lists, listed(labels, &topics)?);
        Ok(format!("{text}, topic: list {number}"))
    }

    /// One act, with the list of those it can be aimed at.
    fn offered(
        &self,
        entries: &[CatalogueEntryV1],
        labels: &[String],
        lists: &mut Vec<String>,
    ) -> Result<String, AgentDecisionError> {
        let act = &entries[0].act;
        let verb = word(&ACTS, act.kind, 0)?;
        if act.target.is_none() {
            return Ok(verb.to_owned());
        }
        let targets = entries
            .chunk_by(|left, right| left.act.target == right.act.target)
            .map(|same| self.target(same, labels, lists))
            .collect::<Result<Vec<_>, _>>()?;
        let number = numbered(lists, listed(labels, &targets)?);
        Ok(format!("{verb}, whom: list {number}"))
    }

    /// Every act, target and topic offered, each step in the catalogue's order.
    fn listing(&self, labels: &[String]) -> Result<String, AgentDecisionError> {
        let mut lists = Vec::new();
        let acts = self
            .content
            .catalogue
            .chunk_by(|left, right| left.act.kind == right.act.kind)
            .map(|same| self.offered(same, labels, &mut lists))
            .collect::<Result<Vec<_>, _>>()?;
        let mut text = ["\nWhat you can do now:\n", &listed(labels, &acts)?].concat();
        for (number, list) in (1..).zip(&lists) {
            text.extend(["list ", &format!("{number}:\n"), list]);
        }
        Ok(text)
    }
}

/// The digest of this renderer's source, which the render digest binds.
#[must_use]
pub fn renderer_code_hash() -> [u8; 32] {
    blake3::hash(include_bytes!("render.rs")).into()
}

/// Renders the canonical prompt of one decision at its slot's `tick`.
///
/// `label_table` holds the scoring labels of the pinned grammar: every list
/// takes them from the first.
///
/// # Errors
///
/// Returns [`AgentDecisionError::InvalidPromptContent`] for labels that do not
/// hold exactly the codes of the content, a label table shorter than a list, a
/// kind without a word or a fact that is no number.
pub fn render_prompt(
    content: &PromptContentV1,
    labels: &PromptLabelsV1,
    tick: u64,
    template: PromptTemplateV1<'_>,
    label_table: &[String],
) -> Result<CanonicalPromptV1, AgentDecisionError> {
    if !labels.fits(content) {
        return Err(INVALID);
    }
    let sections = content.sections();
    let names = sections
        .observations
        .entities
        .iter()
        .filter_map(|entry| match entry {
            EntityEntryV1::Named {
                entity,
                display_name,
                ..
            } => Some((*entity, display_name.as_str())),
            EntityEntryV1::StandIn { .. } => None,
        })
        .collect();
    let writer = Writer {
        content: sections,
        labels,
        names,
    };
    let situation = writer.situation(tick)?;
    let listing = writer.listing(label_table)?;
    let start = template.opening.len() + situation.len();
    let end = start + listing.len();
    let text = [template.opening, &situation, &listing, template.closing].concat();
    Ok(CanonicalPromptV1 {
        text,
        listing: start..end,
    })
}
