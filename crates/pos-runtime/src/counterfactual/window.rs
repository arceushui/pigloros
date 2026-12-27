//! The provisional window of one Fork generation.
//!
//! The window is the committed, non-checkpoint Events of the generation's
//! earlier Ticks, in Fork Timeline order, as stored. A later Tick's Drivers
//! are forwarded it read-only. It retains only Events some Driver subscribes
//! to and a public pass may show, and it is bounded by one Driver's forwarding
//! cap and one batch's bytes; an Event over either bound marks it full, after
//! which it retains nothing more.

use std::collections::HashSet;

use pos_core::{Event, Kind, MAX_FORWARDED_EVENTS_PER_DRIVER_V1, MAX_PIPELINE_DRAFT_BATCH_BYTES};

use super::coordinator::COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1;
use super::declared_observation::DeclaredDriverObservationV1;
use crate::registry::{consent_visible_event, driver_visible_event, OperationContext};

/// The retained Events of a generation's earlier Ticks.
pub(super) struct ProvisionalWindowV1 {
    subscriptions: HashSet<Kind>,
    events: Vec<Event>,
    bytes: usize,
    full: bool,
}

impl ProvisionalWindowV1 {
    /// An empty window for Drivers that declare `drivers`.
    pub(super) fn new(drivers: &[DeclaredDriverObservationV1]) -> Self {
        Self {
            subscriptions: drivers
                .iter()
                .flat_map(|driver| driver.event_subscriptions.iter().cloned())
                .collect(),
            events: Vec::new(),
            bytes: 0,
            full: false,
        }
    }

    /// Retain `event` if a Driver may be forwarded it and the window can take
    /// it.
    pub(super) fn retain(&mut self, event: &Event) {
        if !self.full && self.keeps(event) {
            self.push(event);
        }
    }

    fn keeps(&self, event: &Event) -> bool {
        self.subscriptions.contains(&event.event_type) && publicly_visible(event)
    }

    fn push(&mut self, event: &Event) {
        let bytes = self
            .bytes
            .saturating_add(event.payload.len())
            .saturating_add(event.event_type.as_str().len());
        self.full = self.events.len() >= MAX_FORWARDED_EVENTS_PER_DRIVER_V1
            || bytes > MAX_PIPELINE_DRAFT_BATCH_BYTES;
        if !self.full {
            self.bytes = bytes;
            self.events.push(event.clone());
        }
    }

    /// The retained Events, in ascending `Seq` order.
    pub(super) fn events(&self) -> &[Event] {
        &self.events
    }

    /// Whether an Event did not fit within the bounds.
    pub(super) const fn is_full(&self) -> bool {
        self.full
    }
}

/// Whether a public pass may show `event` to a Driver, checkpoint Events
/// excluded.
pub(super) fn publicly_visible(event: &Event) -> bool {
    event.event_type.as_str() != COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1
        && driver_visible_event(event)
        && consent_visible_event(&OperationContext::Public, event)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::{CanonicalBytes, EntityId, EventId, Hash, SchemaVersion, Seq, WallTime};

    use super::*;

    const KIND: &str = "agent.window";

    fn event_of(kind: &str, payload_len: usize) -> Event {
        Event {
            id: EventId::new(),
            entity: EntityId::new(),
            event_type: Kind::new(kind),
            payload: CanonicalBytes::from_vec(vec![0; payload_len]),
            wall_time: WallTime::from_micros(1),
            seq: Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0; 32]),
        }
    }

    fn window(kinds: &[&str]) -> ProvisionalWindowV1 {
        ProvisionalWindowV1::new(&[DeclaredDriverObservationV1 {
            verified_prefix_required: false,
            event_subscriptions: kinds.iter().copied().map(Kind::new).collect(),
        }])
    }

    fn retained(window: &ProvisionalWindowV1) -> Vec<&str> {
        window
            .events()
            .iter()
            .map(|event| event.event_type.as_str())
            .collect()
    }

    #[test]
    fn only_subscribed_publicly_visible_non_checkpoint_events_are_retained() {
        let hidden = [
            COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1,
            "consent.grant",
            pos_core::HOST_CONSENT_CLOSED_EVENT_TYPE,
            pos_core::GEOGRAPHIC_CELL_EVENT_TYPE,
            "persona.trait",
        ];
        let mut window = window(&[&hidden[..], &[KIND]].concat());
        for kind in hidden {
            window.retain(&event_of(kind, 1));
        }
        window.retain(&event_of("agent.unsubscribed", 1));
        window.retain(&event_of(KIND, 1));
        assert_eq!(retained(&window), vec![KIND]);
        assert!(!window.is_full());
    }

    #[test]
    fn the_count_bound_is_one_drivers_forwarding_cap() {
        let mut window = window(&[KIND]);
        let event = event_of(KIND, 0);
        for _ in 0..MAX_FORWARDED_EVENTS_PER_DRIVER_V1 {
            window.retain(&event);
        }
        assert_eq!(window.events().len(), MAX_FORWARDED_EVENTS_PER_DRIVER_V1);
        assert!(!window.is_full());
        window.retain(&event);
        assert_eq!(window.events().len(), MAX_FORWARDED_EVENTS_PER_DRIVER_V1);
        assert!(window.is_full());
    }

    #[test]
    fn the_byte_bound_counts_payload_and_event_type_bytes_exactly() {
        let mut window = window(&[KIND]);
        let at_bound = event_of(KIND, MAX_PIPELINE_DRAFT_BATCH_BYTES - KIND.len());
        window.retain(&at_bound);
        assert_eq!(window.events().len(), 1);
        assert!(!window.is_full());
        window.retain(&event_of(KIND, 0));
        assert_eq!(window.events().len(), 1);
        assert!(window.is_full());
    }

    #[test]
    fn a_full_window_retains_nothing_more() {
        let mut window = window(&[KIND]);
        window.retain(&event_of(KIND, MAX_PIPELINE_DRAFT_BATCH_BYTES));
        assert!(window.is_full());
        window.retain(&event_of(KIND, 0));
        assert!(window.events().is_empty());
    }
}
