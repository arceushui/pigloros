//! The four documents a room with model residents carries.
//!
//! Each is canonical JSON with exactly the members its type names, fields being
//! declared in canonical order, so a document that does not re-encode to its
//! own bytes is refused.

use super::rules::ResidentAdmissionError;
use super::step::{
    GoalProgressV1, GoalRuleV1, ItemEventV1, ItemRoleV1, ItemTriggerV1, MemoryRuleV1,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::BTreeSet;

/// The most bytes of one document.
pub const MAX_DOCUMENT_BYTES: usize = 65_536;

const REFUSED: ResidentAdmissionError = ResidentAdmissionError::DocumentInvalid;
const LABEL_BYTES: usize = 64;
const TEXT_CHARACTERS: usize = 280;

#[derive(Serialize, Deserialize)]
enum GoalsSchema {
    #[serde(rename = "pigloros.resident-goals.v1")]
    V1,
}

#[derive(Serialize, Deserialize)]
enum MemorySchema {
    #[serde(rename = "pigloros.resident-memory-codes.v1")]
    V1,
}

#[derive(Serialize, Deserialize)]
enum TopicsSchema {
    #[serde(rename = "pigloros.speech-topics.v1")]
    V1,
}

#[derive(Serialize, Deserialize)]
enum TemplatesSchema {
    #[serde(rename = "pigloros.speech-templates.v1")]
    V1,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum WireEvent {
    Act,
    Fact,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum WireRole {
    Actor,
    Target,
    Observer,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireTrigger {
    code: u16,
    event: WireEvent,
    role: WireRole,
    topic: Option<u16>,
}

impl WireTrigger {
    /// The trigger, where it names an act or fact kind that can be seen.
    fn admit(&self) -> Result<ItemTriggerV1, ResidentAdmissionError> {
        let (event, known) = match self.event {
            WireEvent::Act => (
                ItemEventV1::Act,
                (1..=7).contains(&self.code) && self.topic != Some(0),
            ),
            // Fact kind 1 is reserved and never produced.
            WireEvent::Fact => (
                ItemEventV1::Fact,
                (2..=6).contains(&self.code)
                    && !matches!(self.role, WireRole::Actor)
                    && self.topic.is_none(),
            ),
        };
        let role = match self.role {
            WireRole::Actor => ItemRoleV1::Actor,
            WireRole::Target => ItemRoleV1::Target,
            WireRole::Observer => ItemRoleV1::Observer,
        };
        known
            .then_some(ItemTriggerV1 {
                event,
                code: self.code,
                role,
                topic: self.topic,
            })
            .ok_or(REFUSED)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireProgress {
    code: u16,
    delta: u16,
    event: WireEvent,
    role: WireRole,
    topic: Option<u16>,
}

impl WireProgress {
    fn admit(&self) -> Result<GoalProgressV1, ResidentAdmissionError> {
        require((1..=1_000).contains(&self.delta))?;
        WireTrigger {
            code: self.code,
            event: self.event,
            role: self.role,
            topic: self.topic,
        }
        .admit()
        .map(|trigger| GoalProgressV1 {
            trigger,
            delta: self.delta,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireGoal {
    code: u16,
    label: String,
    progress: Vec<WireProgress>,
    target: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoalsDocument {
    goals: Vec<WireGoal>,
    schema: GoalsSchema,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireKind {
    code: u16,
    label: String,
    reinforce: u32,
    salience: u32,
    trigger: WireTrigger,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoryDocument {
    kinds: Vec<WireKind>,
    schema: MemorySchema,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireTopic {
    code: u16,
    label: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TopicsDocument {
    schema: TopicsSchema,
    topics: Vec<WireTopic>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireTemplate {
    act: u16,
    text: String,
    topic: Option<u16>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplatesDocument {
    language: String,
    schema: TemplatesSchema,
    templates: Vec<WireTemplate>,
}

fn require(holds: bool) -> Result<(), ResidentAdmissionError> {
    holds.then_some(()).ok_or(REFUSED)
}

/// A document of at most [`MAX_DOCUMENT_BYTES`] whose bytes are canonical.
fn canonical<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<T, ResidentAdmissionError> {
    require(bytes.len() <= MAX_DOCUMENT_BYTES)?;
    let document: T = serde_json::from_slice(bytes).map_err(|_| REFUSED)?;
    let encoded = serde_json::to_vec(&document).map_err(|_| REFUSED)?;
    require(encoded == bytes)?;
    Ok(document)
}

/// Between 1 and `most` codes, none 0, ascending and each once.
fn codes_in_order(codes: &[u16], most: usize) -> Result<(), ResidentAdmissionError> {
    require(
        (1..=most).contains(&codes.len())
            && codes.first() != Some(&0)
            && codes.windows(2).all(|pair| pair[0] < pair[1]),
    )
}

fn label(text: &str) -> Result<(), ResidentAdmissionError> {
    require((1..=LABEL_BYTES).contains(&text.len()) && !text.chars().any(char::is_control))
}

/// The goals of a `resident_goals` document.
///
/// # Errors
///
/// Returns [`ResidentAdmissionError::DocumentInvalid`] for any other bytes.
pub fn goal_rules(bytes: &[u8]) -> Result<Vec<GoalRuleV1>, ResidentAdmissionError> {
    let document: GoalsDocument = canonical(bytes)?;
    let codes: Vec<u16> = document.goals.iter().map(|goal| goal.code).collect();
    codes_in_order(&codes, 64)?;
    document
        .goals
        .into_iter()
        .map(|goal| {
            label(&goal.label)?;
            require((1..=8).contains(&goal.progress.len()))?;
            require((1..=1_000_000).contains(&goal.target))?;
            Ok(GoalRuleV1 {
                code: goal.code,
                progress: goal
                    .progress
                    .iter()
                    .map(WireProgress::admit)
                    .collect::<Result<_, _>>()?,
                target: goal.target,
            })
        })
        .collect()
}

/// The memory kinds of a `resident_memory_codes` document.
///
/// # Errors
///
/// Returns [`ResidentAdmissionError::DocumentInvalid`] for any other bytes.
pub fn memory_rules(bytes: &[u8]) -> Result<Vec<MemoryRuleV1>, ResidentAdmissionError> {
    let document: MemoryDocument = canonical(bytes)?;
    let codes: Vec<u16> = document.kinds.iter().map(|kind| kind.code).collect();
    codes_in_order(&codes, 64)?;
    document
        .kinds
        .into_iter()
        .map(|kind| {
            label(&kind.label)?;
            require((1..=1_000_000).contains(&kind.salience))?;
            require(kind.reinforce <= 1_000_000)?;
            Ok(MemoryRuleV1 {
                code: kind.code,
                trigger: kind.trigger.admit()?,
                salience: kind.salience,
                reinforce: kind.reinforce,
            })
        })
        .collect()
}

/// The topic codes of a `speech_topics` document.
///
/// # Errors
///
/// Returns [`ResidentAdmissionError::DocumentInvalid`] for any other bytes.
pub fn topic_codes(bytes: &[u8]) -> Result<BTreeSet<u16>, ResidentAdmissionError> {
    let document: TopicsDocument = canonical(bytes)?;
    let codes: Vec<u16> = document.topics.iter().map(|topic| topic.code).collect();
    codes_in_order(&codes, 256)?;
    document
        .topics
        .iter()
        .try_for_each(|topic| label(&topic.label))?;
    Ok(codes.into_iter().collect())
}

/// A language tag of at most 16 bytes: subtags of 1 to 8 letters and digits,
/// the first of letters only.
fn language_tag(tag: &str) -> bool {
    let mut subtags = tag.split('-');
    let sized = |subtag: &str| (1..=8).contains(&subtag.len());
    tag.len() <= 16
        && subtags.next().is_some_and(|primary| {
            sized(primary) && primary.bytes().all(|byte| byte.is_ascii_alphabetic())
        })
        && subtags
            .all(|subtag| sized(subtag) && subtag.bytes().all(|byte| byte.is_ascii_alphanumeric()))
}

/// Whether every brace of `text` opens or closes one of `names`.
fn only_placeholders(text: &str, names: &[&str]) -> bool {
    let plain = |part: &str| !part.contains('}');
    let mut parts = text.split('{');
    parts.next().is_some_and(plain)
        && parts.all(|part| {
            part.split_once('}')
                .is_some_and(|(name, rest)| names.contains(&name) && plain(rest))
        })
}

impl WireTemplate {
    fn admit(&self) -> Result<(), ResidentAdmissionError> {
        require((1..=7).contains(&self.act) && self.topic != Some(0))?;
        // A greeting and a goodbye have no topic.
        let topical = !matches!(self.act, 1 | 7);
        require(topical || self.topic.is_none())?;
        let names: &[&str] = if topical {
            &["actor", "target", "topic"]
        } else {
            &["actor", "target"]
        };
        require((1..=TEXT_CHARACTERS).contains(&self.text.chars().count()))?;
        require(only_placeholders(&self.text, names))
    }
}

/// Checks a `speech_templates` document.
///
/// # Errors
///
/// Returns [`ResidentAdmissionError::DocumentInvalid`] for any other bytes.
pub fn check_templates(bytes: &[u8]) -> Result<(), ResidentAdmissionError> {
    let document: TemplatesDocument = canonical(bytes)?;
    let templates = &document.templates;
    require(language_tag(&document.language) && templates.len() <= 512)?;
    let keys: Vec<(u16, Option<u16>)> = templates
        .iter()
        .map(|template| (template.act, template.topic))
        .collect();
    require(keys.windows(2).all(|pair| pair[0] < pair[1]))?;
    require((1..=7).all(|act| keys.contains(&(act, None))))?;
    templates.iter().try_for_each(WireTemplate::admit)
}
