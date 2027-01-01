//! Who may say what: the catalogue of one request and the check at commit.

use super::act::{Dialogue, ResidentHistoryV1, SpeechActV1};
use super::ResidentRoomV1;
use crate::protocol::choice::{SpeechKindV1, WAIT_ACT_KIND};
use crate::protocol::content::{CatalogueEntryV1, ContentActV1};
use crate::protocol::result::ModelNoActionV2;
use pos_core::ids::EntityId;

/// The acts a resident may choose at request Tick `tick`.
///
/// `wait` and what it may say to each other persona or agent participant.
///
/// The content record puts the entries in canonical order.
#[must_use]
pub fn resident_catalogue(
    room: &ResidentRoomV1,
    history: &ResidentHistoryV1,
    tick: u64,
) -> Vec<CatalogueEntryV1> {
    let mut entries = vec![CatalogueEntryV1 {
        act: ContentActV1 {
            kind: WAIT_ACT_KIND,
            target: None,
            reference: None,
            arguments: Vec::new(),
        },
        topic: None,
    }];
    let others = room
        .targets
        .iter()
        .copied()
        .filter(|&other| other != history.resident());
    for other in others {
        history
            .dialogue(room, other)
            .offer_entries(tick, &mut entries);
    }
    entries
}

/// Checks a resident's chosen act at its commit Tick, `act.tick`.
///
/// It is checked against what was committed before that Tick.
///
/// The window is not checked again: what was chosen in time is still said.
///
/// # Errors
///
/// Returns [`ModelNoActionV2::ExchangeClosed`] where the act has no place any
/// more, being answered, closed by a goodbye, held back, just said or overtaken
/// by what was said since it was chosen, or is none the resident could have
/// chosen; or [`ModelNoActionV2::TargetCap`] for a starting act at the cap.
pub fn check_commit(
    room: &ResidentRoomV1,
    history: &ResidentHistoryV1,
    act: &SpeechActV1,
) -> Result<(), ModelNoActionV2> {
    let dialogue = history.dialogue(room, act.target);
    let own = act.actor == history.resident() && act.is_well_formed();
    if !own || !dialogue.has_place(act) {
        return Err(ModelNoActionV2::ExchangeClosed);
    }
    if act.starts() && dialogue.capped(act.tick) {
        return Err(ModelNoActionV2::TargetCap);
    }
    Ok(())
}

/// The kind whose answer an unanswered question or offer waits behind.
const fn partner(kind: SpeechKindV1) -> SpeechKindV1 {
    if matches!(kind, SpeechKindV1::Ask) {
        SpeechKindV1::Offer
    } else {
        SpeechKindV1::Ask
    }
}

impl<'a> Dialogue<'a> {
    /// The accepts and refusals `actor` committed before `tick`, each with what
    /// it names.
    fn answers(
        &self,
        tick: u64,
        actor: EntityId,
    ) -> impl Iterator<Item = (&'a SpeechActV1, &'a SpeechActV1)> + use<'_, 'a> {
        self.said(tick, actor)
            .filter(|act| matches!(act.kind, SpeechKindV1::Accept | SpeechKindV1::Refuse))
            .filter_map(|answer| self.named(answer).map(|named| (answer, named)))
    }

    /// Whether the target of `item` has answered it: an answer covers the one
    /// it names and every earlier one of that kind on that topic.
    fn answered(&self, tick: u64, item: &SpeechActV1) -> bool {
        self.answers(tick, item.target).any(|(answer, named)| {
            answer.tick > item.tick && named.kind == item.kind && answer.topic == item.topic
        })
    }

    /// The last act of one kind on one topic that `actor` committed.
    fn latest(
        &self,
        tick: u64,
        actor: EntityId,
        kind: SpeechKindV1,
        topic: Option<u16>,
    ) -> Option<&'a SpeechActV1> {
        self.said(tick, actor)
            .rfind(|act| act.kind == kind && act.topic == topic)
    }

    /// The Tick of the latest goodbye between the two, whoever said it.
    fn latest_goodbye(&self, tick: u64) -> Option<u64> {
        self.before(tick)
            .iter()
            .rfind(|act| act.kind == SpeechKindV1::Leave)
            .map(|leave| leave.tick)
    }

    /// The resident's questions and offers that are neither answered nor
    /// closed by a goodbye.
    fn unsettled(&self, tick: u64) -> impl Iterator<Item = &'a SpeechActV1> + use<'_, 'a> {
        self.said(tick, self.resident).filter(move |act| {
            matches!(act.kind, SpeechKindV1::Ask | SpeechKindV1::Offer)
                && !self.closed(tick, act.tick)
                && !self.answered(tick, act)
        })
    }

    /// The question or offer of `actor` that the other may still answer.
    fn open_item(
        &self,
        tick: u64,
        actor: EntityId,
        kind: SpeechKindV1,
        topic: Option<u16>,
    ) -> Option<&'a SpeechActV1> {
        let window = self.room.rules.act_window;
        self.latest(tick, actor, kind, topic).filter(|item| {
            !self.closed(tick, item.tick)
                && !self.answered(tick, item)
                && (item.tick.saturating_add(window) >= tick || self.waited(tick, item))
        })
    }

    /// Whether `item` waited behind the partner asked or offered after it,
    /// which was answered within the window.
    fn waited(&self, tick: u64, item: &SpeechActV1) -> bool {
        let window = self.room.rules.act_window;
        self.answers(tick, item.target).any(|(answer, named)| {
            answer.tick.saturating_add(window) >= tick
                && named.kind == partner(item.kind)
                && answer.topic == item.topic
                && named.tick > item.tick
                && named.tick <= item.tick.saturating_add(window)
        })
    }

    /// Whether the resident's question or offer is open, or unanswered and
    /// still waiting its turn behind an open partner.
    fn awaiting(&self, tick: u64, kind: SpeechKindV1, topic: Option<u16>) -> bool {
        let window = self.room.rules.act_window;
        self.open_item(tick, self.resident, kind, topic).is_some()
            || self
                .latest(tick, self.resident, kind, topic)
                .filter(|item| !self.closed(tick, item.tick) && !self.answered(tick, item))
                .zip(self.open_item(tick, self.resident, partner(kind), topic))
                .is_some_and(|(item, open)| {
                    open.tick > item.tick && open.tick <= item.tick.saturating_add(window)
                })
    }

    /// Whether a question or offer was awaiting its answer at some Tick from
    /// the commit distance before `tick` to `tick`.
    fn was_awaiting(&self, tick: u64, kind: SpeechKindV1, topic: Option<u16>) -> bool {
        (tick.saturating_sub(self.room.rules.commit_distance)..=tick)
            .any(|earlier| self.awaiting(earlier, kind, topic))
    }

    /// Whether the resident is still waiting to be answered.
    fn waiting(&self, tick: u64) -> bool {
        self.unsettled(tick)
            .any(|item| self.was_awaiting(tick, item.kind, item.topic))
    }

    /// Whether a question or offer made since the latest goodbye went
    /// unanswered, and the resident stopped waiting for it lately.
    fn gave_up(&self, tick: u64) -> bool {
        let until = tick.saturating_sub(self.room.rules.commit_distance);
        let from = until.saturating_sub(self.room.rules.act_window);
        self.unsettled(tick)
            .any(|item| (from..until).any(|earlier| self.awaiting(earlier, item.kind, item.topic)))
    }

    /// Whether `act` is the other's reply to an act of `kind`.
    fn replies(&self, act: &SpeechActV1, kind: SpeechKindV1) -> bool {
        if kind == SpeechKindV1::Greet {
            act.kind == SpeechKindV1::Greet && act.names.is_some()
        } else {
            matches!(act.kind, SpeechKindV1::Accept | SpeechKindV1::Refuse)
                && self.named(act).is_some_and(|named| named.kind == kind)
        }
    }

    /// Whether the resident said the same thing, or had it answered, so lately
    /// that it is not said again yet.
    fn said_lately(&self, tick: u64, kind: SpeechKindV1, topic: Option<u16>) -> bool {
        let distance = self.room.rules.commit_distance;
        let since = tick.saturating_sub(self.room.rules.act_window.saturating_add(distance));
        let recent = |act: &SpeechActV1| act.tick >= since && act.topic == topic;
        let awaits = matches!(kind, SpeechKindV1::Ask | SpeechKindV1::Offer);
        self.said(tick, self.resident)
            .any(|act| recent(act) && act.kind == kind)
            || self
                .said(tick, self.other)
                .any(|act| recent(act) && self.replies(act, kind))
            || (awaits && self.was_awaiting(tick, kind, topic))
    }

    /// Whether the other has spoken again: an act other than a goodbye, chosen
    /// after `since` could be heard.
    fn spoke_since(&self, tick: u64, since: u64) -> bool {
        self.said(tick, self.other)
            .any(|act| act.kind != SpeechKindV1::Leave && self.request_tick(act) > since)
    }

    /// Whether a goodbye passed between the two lately, either way, and the
    /// other has not spoken again.
    fn holding_back(&self, tick: u64) -> bool {
        let rules = &self.room.rules;
        let span = rules.goodbye_ticks.max(rules.act_window);
        self.latest_goodbye(tick)
            .is_some_and(|left| tick - left <= span && !self.spoke_since(tick, left))
    }

    /// Whether a hello may be started: no answer is awaited, and nothing was
    /// said for the quiet ticks or a goodbye came last.
    fn apart(&self, tick: u64) -> bool {
        let since = tick.saturating_sub(self.room.rules.quiet_ticks);
        let spoke = self
            .before(tick)
            .iter()
            .rfind(|act| act.kind != SpeechKindV1::Leave)
            .map(|act| act.tick);
        !self.waiting(tick)
            && spoke.is_none_or(|at| {
                at < since || self.latest_goodbye(tick).is_some_and(|left| left >= at)
            })
    }

    /// Whether the resident has started all it may with the other in the window
    /// that ends at `tick`.
    fn capped(&self, tick: u64) -> bool {
        let window = self.room.rules.target_window;
        let started = self
            .said(tick, self.resident)
            .filter(|act| act.starts() && act.tick.saturating_add(window) > tick)
            .count();
        started >= self.room.rules.target_acts_max
    }

    /// The other's greeting that the resident may still return.
    fn open_greeting(&self, tick: u64) -> Option<&'a SpeechActV1> {
        let rules = &self.room.rules;
        self.said(tick, self.other)
            .rfind(|act| act.kind == SpeechKindV1::Greet && act.names.is_none())
            .filter(|greeting| {
                greeting.tick.saturating_add(rules.act_window) >= tick
                    && !self.closed(tick, greeting.tick)
                    && !self.said(tick, self.resident).any(|act| {
                        act.kind == SpeechKindV1::Greet
                            && act.tick.saturating_add(rules.commit_distance) >= greeting.tick
                    })
            })
    }

    /// Whether the resident said goodbye from `since`, counting one still on
    /// its way when `since` could first be heard.
    fn left_since(&self, tick: u64, since: u64) -> bool {
        self.said(tick, self.resident)
            .any(|act| act.kind == SpeechKindV1::Leave && act.tick >= since)
    }

    /// The other's goodbye that the resident may still return.
    fn open_goodbye(&self, tick: u64) -> Option<&'a SpeechActV1> {
        let rules = &self.room.rules;
        self.said(tick, self.other)
            .rfind(|act| act.kind == SpeechKindV1::Leave && act.names.is_none())
            .filter(|goodbye| {
                let since = goodbye.tick.saturating_sub(rules.commit_distance);
                goodbye.tick.saturating_add(rules.act_window) >= tick
                    && !self.left_since(tick, since)
                    && !self.spoke_since(tick, goodbye.tick)
            })
    }

    /// Whether there is a talk to end: both have spoken since the latest
    /// goodbye, and did so lately or the resident was met with silence.
    fn talking(&self, tick: u64) -> bool {
        let rules = &self.room.rules;
        let left = self.latest_goodbye(tick);
        let last = |actor| {
            self.said(tick, actor)
                .rfind(|act| act.kind != SpeechKindV1::Leave && left.is_none_or(|at| act.tick > at))
                .map(|act| act.tick)
        };
        let gap = rules.act_window.saturating_add(rules.commit_distance);
        last(self.resident)
            .zip(last(self.other))
            .is_some_and(|(own, theirs)| {
                let lately = own.max(theirs).saturating_add(rules.act_window) >= tick
                    && own.abs_diff(theirs) <= gap;
                lately || self.gave_up(tick)
            })
    }

    fn entry(
        &self,
        tick: u64,
        kind: SpeechKindV1,
        topic: Option<u16>,
        names: Option<u64>,
    ) -> CatalogueEntryV1 {
        SpeechActV1 {
            tick,
            actor: self.resident,
            target: self.other,
            kind,
            topic,
            names,
        }
        .catalogue_entry()
    }

    /// Adds what the resident may say to the other at `tick`.
    fn offer_entries(&self, tick: u64, entries: &mut Vec<CatalogueEntryV1>) {
        let may_start = !self.capped(tick) && !self.holding_back(tick);
        let greeting = self
            .open_greeting(tick)
            .map(|greeting| Some(greeting.tick))
            .or_else(|| {
                let fresh = may_start && !self.said_lately(tick, SpeechKindV1::Greet, None);
                (fresh && self.apart(tick)).then_some(None)
            });
        if let Some(names) = greeting {
            entries.push(self.entry(tick, SpeechKindV1::Greet, None, names));
        }
        let goodbye = self
            .open_goodbye(tick)
            .map(|goodbye| Some(goodbye.tick))
            .or_else(|| (!self.waiting(tick) && self.talking(tick)).then_some(None));
        if let Some(names) = goodbye {
            entries.push(self.entry(tick, SpeechKindV1::Leave, None, names));
        }
        for &topic in &self.room.speech_topics {
            self.offer_answers(tick, topic, entries);
            if may_start {
                self.offer_starts(tick, topic, entries);
            }
        }
    }

    /// An accept and a refusal of the latest open question or offer on `topic`.
    fn offer_answers(&self, tick: u64, topic: u16, entries: &mut Vec<CatalogueEntryV1>) {
        let open = [SpeechKindV1::Ask, SpeechKindV1::Offer]
            .into_iter()
            .filter_map(|kind| self.open_item(tick, self.other, kind, Some(topic)))
            .max_by_key(|item| item.tick);
        if let Some(item) = open {
            for kind in [SpeechKindV1::Accept, SpeechKindV1::Refuse] {
                entries.push(self.entry(tick, kind, Some(topic), Some(item.tick)));
            }
        }
    }

    fn offer_starts(&self, tick: u64, topic: u16, entries: &mut Vec<CatalogueEntryV1>) {
        for kind in [SpeechKindV1::Ask, SpeechKindV1::Tell, SpeechKindV1::Offer] {
            if !self.said_lately(tick, kind, Some(topic)) {
                entries.push(self.entry(tick, kind, Some(topic), None));
            }
        }
    }

    /// Whether what was said since a starting act was chosen leaves it no
    /// place: a goodbye, and for a hello any word but a hello.
    fn overtaken(&self, act: &SpeechActV1) -> bool {
        let chosen = self.request_tick(act);
        self.before(act.tick)
            .iter()
            .filter(|said| said.tick >= chosen)
            .any(|said| {
                said.kind == SpeechKindV1::Leave
                    || (act.kind == SpeechKindV1::Greet && said.kind != SpeechKindV1::Greet)
            })
    }

    /// Whether the chosen act still has a place at its commit Tick.
    fn has_place(&self, act: &SpeechActV1) -> bool {
        let tick = act.tick;
        let distance = self.room.rules.commit_distance;
        match (act.kind, act.names) {
            (SpeechKindV1::Accept | SpeechKindV1::Refuse, Some(_)) => self
                .named(act)
                .is_some_and(|item| !self.answered(tick, item) && !self.closed(tick, item.tick)),
            (SpeechKindV1::Greet, Some(at)) => {
                !self.closed(tick, at)
                    && !self.said(tick, self.resident).any(|own| {
                        own.kind == SpeechKindV1::Greet && own.tick.saturating_add(distance) >= at
                    })
            }
            (SpeechKindV1::Leave, Some(at)) => {
                !self.left_since(tick, at.saturating_sub(distance)) && !self.spoke_since(tick, at)
            }
            (SpeechKindV1::Leave, None) => {
                !self.left_since(tick, self.request_tick(act)) && !self.waiting(tick)
            }
            _ => {
                !self.holding_back(tick)
                    && !self.overtaken(act)
                    && !self.said_lately(tick, act.kind, act.topic)
            }
        }
    }
}
