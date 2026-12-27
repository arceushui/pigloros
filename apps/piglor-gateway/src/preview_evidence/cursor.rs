//! The two cursors of one evidence read.
//!
//! A cursor names its preview and ensemble, the Fork generations and the
//! redaction generation it was made under, and where the next page starts.
//! Only text this server could have written is a cursor: every field has one
//! form and its numbers stay within what the resource holds, which also keeps
//! it within the page cursor's length and characters.

use pos_core::EventId;
use pos_runtime::MAX_ROOM_PARTICIPANTS_V1;
use ulid::Ulid;

use super::EvidenceErrorV1;
use crate::executor::counterfactual::records::MAX_MEMBERS;

/// The kind field of a reaction cursor.
const REACTIONS: &str = "er1";
/// The kind field of a knowledge cursor.
const KNOWLEDGE: &str = "ek1";
/// The largest integer a number of the resource holds.
const MAXIMUM_INTEGER: u64 = 9_007_199_254_740_991;
/// The most knowledge entries of one ensemble: one per Fork and participant.
const MAXIMUM_ENTRIES: usize = MAX_MEMBERS as usize * MAX_ROOM_PARTICIPANTS_V1;

/// The preview and ensemble a cursor belongs to.
#[derive(Clone, Copy, Debug)]
pub(super) struct BoundV1 {
    /// The preview.
    pub(super) preview_id: EventId,
    /// Its ensemble.
    pub(super) ensemble_id: Ulid,
}

/// What a read and every cursor made by it are pinned to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PinsV1 {
    /// The digest of every Fork generation in ordinal order, in hex.
    pub(super) forks: String,
    /// The store's redaction generation.
    pub(super) redaction: u64,
}

impl PinsV1 {
    /// Refuse a read pinned to `now` that began, or whose cursor was made,
    /// under these pins.
    pub(super) fn still(&self, now: &Self) -> Result<(), EvidenceErrorV1> {
        if self.forks != now.forks {
            Err(EvidenceErrorV1::ForkChanged)
        } else if self.redaction != now.redaction {
            Err(EvidenceErrorV1::Redacted)
        } else {
            Ok(())
        }
    }
}

/// The last reaction of a page: the next page starts after it. Positions are
/// ordered by Fork ordinal, then `Seq`, and the default is before them all.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct ReactionPositionV1 {
    /// The Fork ordinal.
    pub(super) fork: u8,
    /// The `Seq` in that Fork.
    pub(super) seq: u64,
}

/// One parsed cursor.
#[derive(Clone, Debug)]
pub(super) struct CursorV1<T> {
    /// What it was made under.
    pub(super) pins: PinsV1,
    /// Where its page starts.
    pub(super) start: T,
}

/// The number `text` writes, when it writes it in its one form.
fn number(text: &str) -> Option<u64> {
    text.parse()
        .ok()
        .filter(|number: &u64| number.to_string() == text)
}

/// Whether `text` is a digest in lower-case hex.
fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// `value`, when it counts from one and the resource can hold it.
fn counted(value: u64) -> Option<u64> {
    (1..=MAXIMUM_INTEGER).contains(&value).then_some(value)
}

/// The pins and the numbers after them of the `kind` cursor `text` of `bound`.
fn parsed(text: &str, kind: &str, bound: BoundV1) -> Option<(PinsV1, Vec<u64>)> {
    let fields: Vec<&str> = text.split('.').collect();
    let [named, preview, ensemble, forks, redaction, numbers @ ..] = fields.as_slice() else {
        return None;
    };
    let ours = *named == kind
        && *preview == bound.preview_id.to_string()
        && *ensemble == bound.ensemble_id.to_string();
    let pins = PinsV1 {
        forks: is_digest(forks).then(|| (*forks).to_owned())?,
        redaction: number(redaction).filter(|redaction| *redaction <= MAXIMUM_INTEGER)?,
    };
    let numbers = numbers
        .iter()
        .map(|text| number(text))
        .collect::<Option<Vec<_>>>()?;
    ours.then_some((pins, numbers))
}

/// The reaction cursor `text` of `bound`.
pub(super) fn reaction_cursor(text: &str, bound: BoundV1) -> Option<CursorV1<ReactionPositionV1>> {
    let (pins, numbers) = parsed(text, REACTIONS, bound)?;
    let [fork, seq] = numbers[..] else {
        return None;
    };
    let fork = u8::try_from(fork).ok().filter(|fork| *fork < MAX_MEMBERS)?;
    let seq = counted(seq)?;
    Some(CursorV1 {
        pins,
        start: ReactionPositionV1 { fork, seq },
    })
}

/// The knowledge cursor `text` of `bound`.
pub(super) fn knowledge_cursor(text: &str, bound: BoundV1) -> Option<CursorV1<usize>> {
    let (pins, numbers) = parsed(text, KNOWLEDGE, bound)?;
    let [start] = numbers[..] else {
        return None;
    };
    let start = usize::try_from(counted(start)?)
        .ok()
        .filter(|start| *start < MAXIMUM_ENTRIES)?;
    Some(CursorV1 { pins, start })
}

/// The fields every cursor of `bound` under `pins` starts with.
fn head(kind: &str, bound: BoundV1, pins: &PinsV1) -> String {
    format!(
        "{kind}.{}.{}.{}.{}",
        bound.preview_id, bound.ensemble_id, pins.forks, pins.redaction
    )
}

/// The reaction cursor that continues after `last`.
pub(super) fn after_reaction(bound: BoundV1, pins: &PinsV1, last: ReactionPositionV1) -> String {
    let head = head(REACTIONS, bound, pins);
    format!("{head}.{}.{}", last.fork, last.seq)
}

/// The knowledge cursor that starts at entry `start`.
pub(super) fn from_entry(bound: BoundV1, pins: &PinsV1, start: usize) -> String {
    let head = head(KNOWLEDGE, bound, pins);
    format!("{head}.{start}")
}
