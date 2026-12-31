//! Driver/Stepper interface.
//!
//! A `Driver` is a plugin component that, given the current state of a timeline,
//! produces the next batch of events. This is the heartbeat of the simulation loop.
//!
//! # Modes
//! - `Live` — the driver produces new events (nondeterministic sources go through the `Recorder`)
//! - `Replay` — the driver reads events from the log (bit-exact)

use pos_core::{
    clock::Seq,
    event::{CanonicalBytes, Event, EventDraft, Kind},
    ids::{EntityId, EventId, TimelineId},
    Hash, KnowledgeSnapshotV1, ObservationSnapshotV1, State,
};
use std::borrow::Cow;
use std::sync::Arc;

use crate::composition::ModelClosureV1;

/// One host-validated Timeline interval in recovery evidence.
///
/// The interval owns source Events through `through`, inclusively. It conveys
/// no store handle or append authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimelineHistorySegment {
    timeline_id: TimelineId,
    through: Seq,
}

impl TimelineHistorySegment {
    #[must_use]
    pub const fn new(timeline_id: TimelineId, through: Seq) -> Self {
        Self {
            timeline_id,
            through,
        }
    }

    #[must_use]
    pub const fn timeline_id(self) -> TimelineId {
        self.timeline_id
    }

    #[must_use]
    pub const fn through(self) -> Seq {
        self.through
    }
}

/// Proof that the host store has committed a child Fork from a restored parent.
///
/// Only the runtime's store-backed Fork path can create this value. A Driver
/// may use it to transfer Timeline-bound recovered state to that child.
pub struct CommittedForkHandoff {
    parent: TimelineId,
    child: TimelineId,
}

impl CommittedForkHandoff {
    pub(crate) const fn new(parent: TimelineId, child: TimelineId) -> Self {
        Self { parent, child }
    }

    #[must_use]
    pub const fn parent(&self) -> TimelineId {
        self.parent
    }

    #[must_use]
    pub const fn child(&self) -> TimelineId {
        self.child
    }
}

/// Header-only view of one immutable Event supplied while constructing recovery evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryEventHeader {
    id: EventId,
    seq: Seq,
    entity: EntityId,
    event_type: Kind,
    causation_id: Option<EventId>,
}

impl RecoveryEventHeader {
    #[must_use]
    pub const fn id(&self) -> EventId {
        self.id
    }

    #[must_use]
    pub const fn seq(&self) -> Seq {
        self.seq
    }

    #[must_use]
    pub const fn entity(&self) -> EntityId {
        self.entity
    }

    #[must_use]
    pub const fn event_type(&self) -> &Kind {
        &self.event_type
    }

    #[must_use]
    pub const fn causation_id(&self) -> Option<EventId> {
        self.causation_id
    }
}

/// One bounded recovery Event: all source headers, but payload only when the Driver requested it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryEvent {
    header: RecoveryEventHeader,
    payload: Option<CanonicalBytes>,
}

impl RecoveryEvent {
    #[must_use]
    pub const fn header(&self) -> &RecoveryEventHeader {
        &self.header
    }

    #[must_use]
    pub const fn payload(&self) -> Option<&CanonicalBytes> {
        self.payload.as_ref()
    }
}

/// Host-filtered, immutable, bounded evidence for one Driver recovery attempt.
#[derive(Clone, Debug)]
pub struct DriverRecoveryEvidence {
    timeline_segments: Vec<TimelineHistorySegment>,
    events: Vec<RecoveryEvent>,
}

impl DriverRecoveryEvidence {
    pub(crate) fn from_events(
        timeline_segments: &[TimelineHistorySegment],
        events: &[Event],
        wants_payload: impl FnMut(&RecoveryEventHeader) -> bool,
    ) -> Self {
        let mut wants_payload = wants_payload;
        let events = events
            .iter()
            .map(|event| {
                let header = RecoveryEventHeader {
                    id: event.id,
                    seq: event.seq,
                    entity: event.entity,
                    event_type: event.event_type.clone(),
                    causation_id: event.causation_id,
                };
                let payload = wants_payload(&header).then(|| event.payload.clone());
                RecoveryEvent { header, payload }
            })
            .collect();
        Self {
            timeline_segments: timeline_segments.to_vec(),
            events,
        }
    }

    #[must_use]
    pub fn timeline_segments(&self) -> &[TimelineHistorySegment] {
        &self.timeline_segments
    }

    #[must_use]
    pub fn events(&self) -> &[RecoveryEvent] {
        &self.events
    }
}

use crate::error::RuntimeError;
use std::collections::hash_map::Entry;

/// A reference to an input a Driver declares it read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectInputRefV1 {
    /// An Event the Driver holds, named by its Timeline sequence number.
    CommittedEvent {
        /// The sequence number of the committed Event.
        seq: Seq,
    },
    /// A recorded node named by its artifact digest.
    NodeDigest {
        /// The artifact digest of the recorded node.
        digest: Hash,
    },
}

/// The most Intervention targets one Driver may declare.
pub const MAX_INTERVENTION_TARGETS_V1: usize = 64;

/// The most bytes in the field of one Intervention target.
pub const MAX_INTERVENTION_TARGET_FIELD_BYTES_V1: usize = 128;

/// A schema and field whose Interventions a Driver asks to see.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterventionTargetV1 {
    /// Schema ID of the intervened target.
    pub target_schema_id: u32,
    /// Field of the target entity assigned by the Intervention.
    pub target_field: String,
}

impl InterventionTargetV1 {
    pub(crate) fn matches(&self, target_schema_id: u32, target_field: &str) -> bool {
        self.target_schema_id == target_schema_id && self.target_field == target_field
    }
}

/// An Intervention as a Driver sees it: its target, effective Tick, value
/// digest and checked value bytes, and the root digest that names it as an
/// input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterventionInputV1 {
    pub(crate) root: Hash,
    pub(crate) target_schema_id: u32,
    pub(crate) target_entity_id: String,
    pub(crate) target_field: String,
    pub(crate) value_digest: Hash,
    pub(crate) value: Arc<[u8]>,
    pub(crate) effective_tick: u64,
}

impl InterventionInputV1 {
    /// The digest that names this Intervention in
    /// [`DirectInputRefV1::NodeDigest`].
    #[must_use]
    pub const fn root(&self) -> Hash {
        self.root
    }

    /// Schema ID of the intervened target.
    #[must_use]
    pub const fn target_schema_id(&self) -> u32 {
        self.target_schema_id
    }

    /// Entity ID of the intervened target.
    #[must_use]
    pub fn target_entity_id(&self) -> &str {
        &self.target_entity_id
    }

    /// Field of the target entity the Intervention assigns.
    #[must_use]
    pub fn target_field(&self) -> &str {
        &self.target_field
    }

    /// Digest of the assigned value or artifact.
    #[must_use]
    pub const fn value_digest(&self) -> Hash {
        self.value_digest
    }

    /// The assigned value bytes, whose digest is [`Self::value_digest`].
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Tick from which the assignment is effective.
    #[must_use]
    pub const fn effective_tick(&self) -> u64 {
        self.effective_tick
    }
}

/// One draft a Driver emits, with the inputs it declares for that draft.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclaredOutputV1 {
    /// The draft to be appended to the timeline.
    pub draft: EventDraft,
    /// Draft-specific inputs, resolved against the output node of this draft.
    pub direct_inputs: Vec<DirectInputRefV1>,
}

/// The output of a single driver step.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StepOutput {
    /// Step-level inputs, resolved against the step node.
    pub step_inputs: Vec<DirectInputRefV1>,
    /// Drafts to be appended to the timeline, in order, with their inputs.
    pub outputs: Vec<DeclaredOutputV1>,
}

/// Identifies a Timeline entity whose projection state is observed by a driver on a tick.
///
/// A driver declares these keys up front so the scheduler only reads the
/// projections it will observe on that tick.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ProjectionKey(EntityId);

impl ProjectionKey {
    #[must_use]
    pub const fn new(entity: EntityId) -> Self {
        Self(entity)
    }

    #[must_use]
    pub const fn entity_id(&self) -> &EntityId {
        &self.0
    }
}

/// Immutable projection state captured at a tick boundary.
///
/// The scheduler creates one snapshot before it steps any driver. Its views own
/// cloned state, so every driver observes the same committed projection state
/// even if later tick work changes the live registry. The snapshot holds the
/// union of every stepped Driver's subscriptions; each [`ObservationView`] is
/// scoped to its own Driver's subscriptions, so no Driver reads a Projection
/// that only another Driver subscribed to.
#[derive(Default)]
pub(crate) struct ObservationSnapshot {
    anchor: Option<SnapshotAnchor>,
    states: std::collections::HashMap<ProjectionKey, State>,
}

/// Identifies the immutable Timeline prefix observed by every Driver in one
/// host-owned tick boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotAnchor {
    pub timeline_id: TimelineId,
    pub observed_through: Seq,
}

impl SnapshotAnchor {
    #[must_use]
    pub const fn new(timeline_id: TimelineId, observed_through: Seq) -> Self {
        Self {
            timeline_id,
            observed_through,
        }
    }

    #[must_use]
    pub const fn timeline_id(self) -> TimelineId {
        self.timeline_id
    }

    #[must_use]
    pub const fn observed_through(self) -> Seq {
        self.observed_through
    }
}

impl ObservationSnapshot {
    #[must_use]
    pub(crate) fn from_subscriptions<'a>(
        subscriptions: impl IntoIterator<Item = &'a ProjectionKey>,
        state_for: impl Fn(&ProjectionKey) -> Option<State>,
    ) -> Self {
        Self::capture(None, subscriptions, state_for)
    }

    #[must_use]
    pub(crate) fn from_anchored_subscriptions<'a>(
        anchor: SnapshotAnchor,
        subscriptions: impl IntoIterator<Item = &'a ProjectionKey>,
        state_for: impl Fn(&ProjectionKey) -> Option<State>,
    ) -> Self {
        Self::capture(Some(anchor), subscriptions, state_for)
    }

    fn capture<'a>(
        anchor: Option<SnapshotAnchor>,
        subscriptions: impl IntoIterator<Item = &'a ProjectionKey>,
        state_for: impl Fn(&ProjectionKey) -> Option<State>,
    ) -> Self {
        let mut states = std::collections::HashMap::new();
        for key in subscriptions {
            if let Entry::Vacant(entry) = states.entry(key.clone()) {
                if let Some(state) = state_for(key) {
                    entry.insert(state);
                }
            }
        }
        Self { anchor, states }
    }

    /// Bind the snapshot's own base cut and every captured authorized state
    /// into one order-independent snapshot digest.
    ///
    /// Only an anchored snapshot has a base cut to bind, so an unanchored
    /// snapshot yields `None`.
    #[must_use]
    pub(crate) fn anchored_digest(&self) -> Option<(Seq, pos_core::Hash)> {
        self.anchor.map(|anchor| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"PiglorOS.ScheduledObservationSnapshot.v1\0");
            hasher.update(&anchor.timeline_id.inner().to_bytes());
            hasher.update(&anchor.observed_through.as_u64().to_be_bytes());
            let ordered: std::collections::BTreeMap<[u8; 16], Vec<u8>> = self
                .states
                .iter()
                .map(|(key, state)| (key.entity_id().inner().to_bytes(), canonical_state(state)))
                .collect();
            hasher.update(&(ordered.len() as u64).to_be_bytes());
            for (entity, state) in ordered {
                hasher.update(&entity);
                hasher.update(&(state.len() as u64).to_be_bytes());
                hasher.update(&state);
            }
            (
                anchor.observed_through,
                pos_core::Hash::from_bytes(*hasher.finalize().as_bytes()),
            )
        })
    }

    #[must_use]
    pub(crate) fn view_for<'a>(&'a self, subscriptions: &[ProjectionKey]) -> ObservationView<'a> {
        self.view_for_events(subscriptions, &[], &[])
    }

    #[must_use]
    pub(crate) fn view_for_events<'a>(
        &'a self,
        subscriptions: &[ProjectionKey],
        events: &'a [Event],
        event_subscriptions: &[Kind],
    ) -> ObservationView<'a> {
        self.view_for_events_after(subscriptions, events, event_subscriptions, Seq::ZERO)
    }

    #[must_use]
    pub(crate) fn view_for_events_after<'a>(
        &'a self,
        subscriptions: &[ProjectionKey],
        events: &'a [Event],
        event_subscriptions: &[Kind],
        after_seq: Seq,
    ) -> ObservationView<'a> {
        let mut scope: Vec<ProjectionKey> = Vec::with_capacity(subscriptions.len());
        for key in subscriptions {
            if !scope.contains(key) {
                scope.push(key.clone());
            }
        }
        ObservationView {
            snapshot: Some(self),
            authorized_snapshot: None,
            authorized_knowledge: None,
            direct_anchor: None,
            len: scope.len(),
            scope,
            events: if event_subscriptions.is_empty() {
                Cow::Borrowed(&[])
            } else {
                Cow::Owned(
                    events
                        .iter()
                        .filter(|event| {
                            event.seq > after_seq && event_subscriptions.contains(&event.event_type)
                        })
                        .cloned()
                        .collect(),
                )
            },
            verified_prefix_events: None,
            interventions: Vec::new(),
        }
    }
}

/// Encode one captured State as canonical JSON with its fields in key order.
///
/// The encoding is total: `serde_json::Map` is key-ordered because the
/// workspace does not enable `preserve_order`, and rendering a JSON `Value`
/// cannot fail because every object key is already a string. No fallback
/// value can therefore stand in for a State.
fn canonical_state(state: &State) -> Vec<u8> {
    let fields: serde_json::Map<String, serde_json::Value> = state
        .fields
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    serde_json::Value::Object(fields).to_string().into_bytes()
}

/// Read-only projection states materialized for one driver tick.
///
/// This view contains the distinct keys declared by a driver's subscriptions.
/// Repeated subscription keys are coalesced because lookup is keyed by
/// [`ProjectionKey`]. Missing projection state is represented by `None`. A key
/// outside the Driver's own subscriptions is never visible, even when another
/// Driver stepped from the same shared snapshot subscribed to it.
///
/// The view also carries any committed [`Event`]s that the runtime chose to
/// forward (e.g. action events for physics drivers). Events are in Timeline
/// `seq` order.
///
/// Host capabilities are deliberately absent from this public input surface.
/// These compile-fail contracts prevent later API growth from silently adding
/// ambient cache, tool, audit, clock/watchdog, or network access:
///
/// ```compile_fail
/// let view = pos_runtime::ObservationView::empty();
/// let _ = view.cache();
/// ```
///
/// ```compile_fail
/// let view = pos_runtime::ObservationView::empty();
/// let _ = view.host_tool("private.lookup");
/// ```
///
/// ```compile_fail
/// let view = pos_runtime::ObservationView::empty();
/// let _ = view.audit_log();
/// ```
///
/// ```compile_fail
/// let view = pos_runtime::ObservationView::empty();
/// let _ = view.wall_clock_or_watchdog();
/// ```
///
/// ```compile_fail
/// let view = pos_runtime::ObservationView::empty();
/// let _ = view.network();
/// ```
pub struct ObservationView<'a> {
    snapshot: Option<&'a ObservationSnapshot>,
    authorized_snapshot: Option<&'a ObservationSnapshotV1>,
    authorized_knowledge: Option<&'a KnowledgeSnapshotV1>,
    direct_anchor: Option<SnapshotAnchor>,
    len: usize,
    /// The distinct subscriptions of the Driver this view was built for.
    scope: Vec<ProjectionKey>,
    events: Cow<'a, [Event]>,
    verified_prefix_events: Option<Vec<Event>>,
    interventions: Vec<InterventionInputV1>,
}

impl ObservationView<'_> {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            snapshot: None,
            authorized_snapshot: None,
            authorized_knowledge: None,
            direct_anchor: None,
            len: 0,
            scope: Vec::new(),
            events: Cow::Borrowed(&[]),
            verified_prefix_events: None,
            interventions: Vec::new(),
        }
    }

    /// Creates an empty view carrying a host-owned snapshot anchor.
    ///
    /// This is useful for direct Driver integration and validation. Registry
    /// hosts continue to construct anchored views from one shared snapshot.
    #[must_use]
    pub const fn anchored_empty(anchor: SnapshotAnchor) -> Self {
        Self {
            snapshot: None,
            authorized_snapshot: None,
            authorized_knowledge: None,
            direct_anchor: Some(anchor),
            len: 0,
            scope: Vec::new(),
            events: Cow::Borrowed(&[]),
            verified_prefix_events: None,
            interventions: Vec::new(),
        }
    }

    /// Return the captured state of one of this Driver's own subscriptions.
    ///
    /// A key outside this Driver's subscriptions returns `None`, even when the
    /// shared pass snapshot holds it for another Driver.
    #[must_use]
    pub fn state_for(&self, key: &ProjectionKey) -> Option<&State> {
        self.scoped_snapshot(key)
            .and_then(|snapshot| snapshot.states.get(key))
    }

    /// The shared snapshot, only for a key inside this Driver's subscriptions.
    fn scoped_snapshot(&self, key: &ProjectionKey) -> Option<&ObservationSnapshot> {
        self.snapshot.filter(|_| self.scope.contains(key))
    }

    /// Return the host-authorized, participant-specific snapshot for this step.
    ///
    /// Legacy public Driver steps return `None`; the authorized admission path
    /// returns exactly one immutable OBS1 value and exposes no projection state.
    #[must_use]
    pub const fn authorized_snapshot(&self) -> Option<&ObservationSnapshotV1> {
        self.authorized_snapshot
    }

    /// Return the exact participant knowledge derived from the authorized OBS1.
    #[must_use]
    pub const fn authorized_knowledge(&self) -> Option<&KnowledgeSnapshotV1> {
        self.authorized_knowledge
    }

    #[must_use]
    pub fn anchor(&self) -> Option<SnapshotAnchor> {
        self.direct_anchor
            .or_else(|| self.snapshot.and_then(|snapshot| snapshot.anchor))
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0 && self.has_no_inputs()
    }

    fn has_no_inputs(&self) -> bool {
        self.interventions.is_empty() && self.has_no_events()
    }

    fn has_no_events(&self) -> bool {
        self.events.is_empty()
            && self
                .verified_prefix_events
                .as_ref()
                .is_none_or(Vec::is_empty)
    }

    /// Committed events forwarded to this driver for the current tick, in
    /// Timeline `seq` order.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        self.events.as_ref()
    }

    /// Events from a host-validated complete prefix, filtered to this Driver's subscriptions.
    #[must_use]
    pub fn verified_prefix_events(&self) -> Option<&[Event]> {
        self.verified_prefix_events.as_deref()
    }

    pub(crate) fn with_verified_prefix_events(mut self, events: Vec<Event>) -> Self {
        self.verified_prefix_events = Some(events);
        self
    }

    /// The Interventions effective at or before this step that target a field
    /// this Driver declared, in plan order.
    ///
    /// The target, the effective Tick, the value digest and the value bytes are
    /// visible. A Driver that reads one names it with
    /// [`DirectInputRefV1::NodeDigest`]
    /// over [`InterventionInputV1::root`].
    #[must_use]
    pub fn interventions(&self) -> &[InterventionInputV1] {
        &self.interventions
    }

    pub(crate) fn with_interventions(mut self, interventions: Vec<InterventionInputV1>) -> Self {
        self.interventions = interventions;
        self
    }
}

impl<'a> ObservationView<'a> {
    /// Construct a view that carries the given events and no projection state.
    ///
    /// Primarily for tests and drivers that only need to fold incoming events.
    #[must_use]
    pub const fn from_events(events: &'a [Event]) -> Self {
        Self {
            snapshot: None,
            authorized_snapshot: None,
            authorized_knowledge: None,
            direct_anchor: None,
            len: 0,
            scope: Vec::new(),
            events: Cow::Borrowed(events),
            verified_prefix_events: None,
            interventions: Vec::new(),
        }
    }
    #[must_use]
    pub(crate) fn from_authorized_snapshot(
        snapshot: &'a ObservationSnapshotV1,
        knowledge: &'a KnowledgeSnapshotV1,
    ) -> Self {
        Self {
            snapshot: None,
            authorized_snapshot: Some(snapshot),
            authorized_knowledge: Some(knowledge),
            direct_anchor: Some(SnapshotAnchor::new(
                snapshot.timeline_id(),
                snapshot.observed_through(),
            )),
            len: snapshot.records().len(),
            scope: Vec::new(),
            events: Cow::Borrowed(&[]),
            verified_prefix_events: None,
            interventions: Vec::new(),
        }
    }
}

impl StepOutput {
    /// Build an output of `drafts` that declare no additional inputs.
    #[must_use]
    pub fn new(drafts: Vec<EventDraft>) -> Self {
        let outputs = drafts
            .into_iter()
            .map(|draft| DeclaredOutputV1 {
                draft,
                direct_inputs: Vec::new(),
            })
            .collect();
        Self::declared(Vec::new(), outputs)
    }

    /// Build an output with no drafts and no declared inputs.
    #[must_use]
    pub const fn empty() -> Self {
        Self::declared(Vec::new(), Vec::new())
    }

    /// Build an output from explicit step-level inputs and declared outputs.
    #[must_use]
    pub const fn declared(
        step_inputs: Vec<DirectInputRefV1>,
        outputs: Vec<DeclaredOutputV1>,
    ) -> Self {
        Self {
            step_inputs,
            outputs,
        }
    }

    /// Iterate the drafts in output order.
    #[must_use]
    pub fn drafts(&self) -> impl ExactSizeIterator<Item = &EventDraft> {
        self.outputs.iter().map(|output| &output.draft)
    }

    /// The step-level inputs the Driver declared.
    #[must_use]
    pub const fn step_inputs(&self) -> &[DirectInputRefV1] {
        self.step_inputs.as_slice()
    }
}

/// A plugin component that produces events on each simulation tick.
///
/// Drivers are called by the runtime's step loop. They receive only the
/// Timeline id and the scoped projection observations they declared; raw
/// `EventStore` access is deliberately unavailable.
///
/// Nondeterministic outputs (LLM calls, sensor reads, RNG) must go through the
/// [`crate::recorder::Recorder`] so replay is bit-exact.
pub trait Driver: Send + Sync {
    /// Produce the next batch of events for this driver's plugin.
    ///
    /// Called once per tick. `observations` contains exactly the projection
    /// states declared in [`Self::subscriptions()`].
    ///
    /// # Errors
    /// Returns [`RuntimeError`] on step failure.
    fn step(
        &mut self,
        timeline: TimelineId,
        observations: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError>;

    /// Human-readable name for this driver (used in logs/diagnostics).
    fn name(&self) -> &'static str;

    /// Minimum interval between ticks (default 100ms = 10 Hz).
    fn tick_interval(&self) -> std::time::Duration {
        std::time::Duration::from_millis(100)
    }

    /// Event types this Driver is allowed to observe at a Tick Boundary.
    ///
    /// The host filters committed Events before exposing them. The default is
    /// an empty set, preserving the least-authority behavior for Drivers that
    /// only need projection state.
    ///
    /// The host reads this answer once, at registration, and uses only that
    /// snapshot afterwards. A Driver that does not require the verified Event
    /// prefix may not subscribe to a consent-sensitive type: registration
    /// rejects it with
    /// [`crate::PluginCompositionErrorV1::CursorSubscriptionToConsentSensitiveType`]
    /// (ADR-021 Revision 4 Decision 1).
    fn event_subscriptions(&self) -> &[Kind] {
        &[]
    }

    /// Intervention targets this Driver asks to see (default empty).
    ///
    /// The host reads this answer once, at registration, and uses only that
    /// snapshot afterwards. A Driver sees only the Interventions whose schema
    /// and field it declares. Registration rejects more than
    /// [`MAX_INTERVENTION_TARGETS_V1`] targets, a field over
    /// [`MAX_INTERVENTION_TARGET_FIELD_BYTES_V1`] bytes, a schema ID of zero, an
    /// empty field, a field with a control character and a duplicate with
    /// [`crate::PluginCompositionErrorV1::InvalidInterventionTargets`].
    fn intervention_targets(&self) -> Vec<InterventionTargetV1> {
        vec![]
    }

    /// The model this Driver calls, or `None` when it calls none.
    ///
    /// Every Driver states it, so that a model provider cannot be admitted
    /// unnamed; a Driver that wraps another answers for the one it wraps. The
    /// host reads this answer once, at registration, and reports it in
    /// [`crate::PluginComposition::models`].
    fn model_closure(&self) -> Option<ModelClosureV1>;

    /// Projection states this driver observes (default empty).
    fn subscriptions(&self) -> &[ProjectionKey] {
        &[]
    }

    /// Whether this Driver requires a host-owned immutable-prefix anchor.
    fn requires_snapshot_anchor(&self) -> bool {
        false
    }

    /// Whether the host must validate a complete prefix and forward its subscribed visible Events.
    ///
    /// Like [`Self::event_subscriptions`], the host reads this answer once, at
    /// registration. The verified prefix is consent-filtered on every pass,
    /// so a consent-sensitive Event hidden by one pass reaches the Driver in a
    /// later pass whose consent shows it.
    fn requires_verified_event_prefix(&self) -> bool {
        false
    }

    /// Selects which recovery Event payloads this Driver needs.
    ///
    /// Every Driver receives source headers needed to verify ordering, but no
    /// payload unless this method selects its header. This callback itself has
    /// no payload, store, or append authority.
    fn needs_recovery_payload(&self, _header: &RecoveryEventHeader) -> bool {
        false
    }

    /// Stage append-committed state from host-filtered immutable evidence.
    ///
    /// Deterministic stateless Drivers need no restoration. Stateful Drivers
    /// may validate only their own records; they receive no store authority or
    /// unselected Event payload. Implementations must not mutate committed
    /// state until [`Self::commit_restore_from_history`].
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] when the Driver's durable history is invalid.
    fn stage_restore_from_history(
        &mut self,
        _evidence: &DriverRecoveryEvidence,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Commits the preceding successful staged recovery.
    fn commit_restore_from_history(&mut self) {}

    /// Discards the preceding staged recovery after another Driver rejects it.
    fn abort_restore_from_history(&mut self) {}

    /// Transfer a restored Driver to a child Timeline after the host commits a Fork.
    ///
    /// The host must first validate and restore the parent's complete prefix,
    /// then create the child in the same store. Drivers that bind recovered
    /// state to a Timeline can update that binding without replaying history.
    fn commit_fork_timeline(&mut self, _handoff: &CommittedForkHandoff) {}

    /// Commit state staged by the preceding successful anchored step.
    fn commit_step(&mut self) {}

    /// Discard state staged by the preceding anchored step.
    fn abort_step(&mut self) {}
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use pos_core::{
        clock::{Seq, WallTime},
        crypto::Hash,
        event::{CanonicalBytes, Event, EventDraft, Kind, SchemaVersion},
        ids::{EntityId, EventId},
    };
    use pos_store::{open_store, StoreConfig};

    trait TestValueExt<T> {
        fn test_ok(self) -> T;
    }

    impl<T, E: std::fmt::Debug> TestValueExt<T> for Result<T, E> {
        fn test_ok(self) -> T {
            self.unwrap_or_else(|error| {
                std::panic::resume_unwind(Box::new(format!(
                    "unexpected driver fixture error: {error:?}"
                )))
            })
        }
    }

    impl<T> TestValueExt<T> for Option<T> {
        fn test_ok(self) -> T {
            self.unwrap_or_else(|| {
                std::panic::resume_unwind(Box::new("missing driver fixture value"))
            })
        }
    }

    struct TickDriver {
        entity: EntityId,
        ticks: u32,
    }

    impl Driver for TickDriver {
        fn name(&self) -> &'static str {
            "tick"
        }
        fn step(
            &mut self,
            _timeline: TimelineId,
            _observations: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            self.ticks += 1;
            let draft = EventDraft::new(
                self.entity,
                Kind::new("tick.event"),
                CanonicalBytes::from_vec(self.ticks.to_le_bytes().to_vec()),
            );
            Ok(StepOutput::new(vec![draft]))
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    struct IdleDriver;
    impl Driver for IdleDriver {
        fn name(&self) -> &'static str {
            "idle"
        }
        fn step(
            &mut self,
            _: TimelineId,
            _: ObservationView<'_>,
        ) -> Result<StepOutput, RuntimeError> {
            Ok(StepOutput::empty())
        }

        #[cfg_attr(coverage_nightly, coverage(off))]
        fn model_closure(&self) -> Option<crate::ModelClosureV1> {
            None
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn driver_produces_drafts() {
        let mut store = open_store(StoreConfig::Memory).test_ok();
        let tl = store.create_timeline("t").test_ok();
        let entity = EntityId::new();
        let mut driver = TickDriver { entity, ticks: 0 };
        let out = driver.step(tl.id(), ObservationView::empty()).test_ok();
        assert_eq!(out.drafts().len(), 1);
        assert_eq!(out.outputs[0].draft.event_type.as_str(), "tick.event");
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn driver_tick_increments() {
        let mut store = open_store(StoreConfig::Memory).test_ok();
        let tl = store.create_timeline("t").test_ok();
        let entity = EntityId::new();
        let mut driver = TickDriver { entity, ticks: 0 };
        driver.step(tl.id(), ObservationView::empty()).test_ok();
        driver.step(tl.id(), ObservationView::empty()).test_ok();
        let out = driver.step(tl.id(), ObservationView::empty()).test_ok();
        // tick 3 — payload contains 3u32 as le bytes
        let payload = out.outputs[0].draft.payload.as_slice();
        assert_eq!(payload, &3u32.to_le_bytes());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn idle_driver_returns_empty() {
        let mut store = open_store(StoreConfig::Memory).test_ok();
        let tl = store.create_timeline("t").test_ok();
        let mut driver = IdleDriver;
        let out = driver.step(tl.id(), ObservationView::empty()).test_ok();
        assert!(out.outputs.is_empty());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn step_output_empty_forms_carry_nothing() {
        let out = StepOutput::new(vec![]);
        assert!(out.outputs.is_empty());
        assert!(out.step_inputs().is_empty());
        let out2 = StepOutput::empty();
        assert!(out2.outputs.is_empty());
        assert!(out2.step_inputs().is_empty());
        assert!(StepOutput::default().outputs.is_empty());
    }

    fn sample_draft(label: &'static str) -> EventDraft {
        EventDraft::new(
            EntityId::new(),
            Kind::new(label),
            CanonicalBytes::from_static(b"payload"),
        )
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn step_output_new_declares_no_inputs() {
        let out = StepOutput::new(vec![sample_draft("first"), sample_draft("second")]);
        assert!(out.step_inputs().is_empty());
        assert_eq!(out.outputs.len(), 2);
        assert!(out.outputs.iter().all(|o| o.direct_inputs.is_empty()));
        let kinds: Vec<&str> = out.drafts().map(|d| d.event_type.as_str()).collect();
        assert_eq!(kinds, ["first", "second"]);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn step_output_declared_carries_both_input_lists() {
        let step_ref = DirectInputRefV1::CommittedEvent {
            seq: Seq::from_u64(3),
        };
        let draft_ref = DirectInputRefV1::NodeDigest {
            digest: Hash::from_bytes([7; 32]),
        };
        let out = StepOutput::declared(
            vec![step_ref],
            vec![
                DeclaredOutputV1 {
                    draft: sample_draft("first"),
                    direct_inputs: vec![draft_ref],
                },
                DeclaredOutputV1 {
                    draft: sample_draft("second"),
                    direct_inputs: Vec::new(),
                },
            ],
        );
        assert_eq!(out.step_inputs(), [step_ref]);
        assert_eq!(out.outputs[0].direct_inputs, [draft_ref]);
        assert!(out.outputs[1].direct_inputs.is_empty());
        let drafts = out.drafts();
        assert_eq!(drafts.len(), 2);
        let kinds: Vec<&str> = drafts.map(|d| d.event_type.as_str()).collect();
        assert_eq!(kinds, ["first", "second"]);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn empty_snapshot_views_are_empty() {
        let snapshot = ObservationSnapshot::default();
        assert!(snapshot.view_for(&[]).is_empty());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn snapshot_anchor() {
        let timeline_id = TimelineId::new();
        let anchor = SnapshotAnchor::new(timeline_id, Seq::from_u64(7));
        let snapshot =
            ObservationSnapshot::from_anchored_subscriptions(anchor, std::iter::empty(), |_| None);

        assert_eq!(snapshot.view_for(&[]).anchor(), Some(anchor));
        assert_eq!(anchor.timeline_id, timeline_id);
        assert_eq!(anchor.observed_through, Seq::from_u64(7));
        assert_eq!(anchor.timeline_id(), timeline_id);
        assert_eq!(anchor.observed_through(), Seq::from_u64(7));
        assert_eq!(ObservationView::empty().anchor(), None);
        let direct = ObservationView::anchored_empty(anchor);
        assert_eq!(direct.anchor(), Some(anchor));
        assert!(direct.is_empty());

        let mut legacy = IdleDriver;
        assert!(!legacy.requires_snapshot_anchor());
        legacy.commit_step();
        legacy.abort_step();
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn default_tick_interval_is_100ms() {
        let d = TickDriver {
            entity: EntityId::new(),
            ticks: 0,
        };
        assert_eq!(d.tick_interval(), std::time::Duration::from_millis(100));
        let idle = IdleDriver;
        assert_eq!(idle.tick_interval(), std::time::Duration::from_millis(100));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn default_subscriptions_are_empty() {
        let d = TickDriver {
            entity: EntityId::new(),
            ticks: 0,
        };
        assert!(d.subscriptions().is_empty());
        assert!(IdleDriver.subscriptions().is_empty());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn observation_view_returns_only_declared_state() {
        assert!(ObservationView::empty().is_empty());
        let seen = ProjectionKey::new(EntityId::new());
        let absent = ProjectionKey::new(EntityId::new());
        let mut state = State::new();
        state.set("ticks", serde_json::json!(3));
        let subscriptions = [seen.clone(), absent.clone()];
        let snapshot = ObservationSnapshot::from_subscriptions(&subscriptions, |key| {
            (key == &seen).then(|| state.clone())
        });
        let view = snapshot.view_for(&subscriptions);
        assert_eq!(view.len(), 2);
        assert!(!view.is_empty());
        assert_eq!(view.state_for(&seen), Some(&state));
        assert_eq!(view.state_for(&absent), None);
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn observation_view_filters_forwarded_events_by_declared_type() {
        let snapshot = ObservationSnapshot::default();
        let events = vec![
            Event {
                id: EventId::new(),
                entity: EntityId::new(),
                event_type: Kind::new("visible.event"),
                payload: CanonicalBytes::from_static(b"visible"),
                wall_time: WallTime::from_micros(1),
                seq: Seq::from_u64(1),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash: Hash::from_bytes([0; 32]),
            },
            Event {
                id: EventId::new(),
                entity: EntityId::new(),
                event_type: Kind::new("hidden.event"),
                payload: CanonicalBytes::from_static(b"hidden"),
                wall_time: WallTime::from_micros(2),
                seq: Seq::from_u64(2),
                causation_id: None,
                correlation_id: None,
                schema_version: SchemaVersion::V1,
                signature: None,
                signature_identity: None,
                origin: None,
                payload_hash: Hash::from_bytes([0; 32]),
            },
        ];
        let view = snapshot.view_for_events(&[], &events, &[Kind::new("visible.event")]);
        assert_eq!(view.events().len(), 1);
        assert!(!view.is_empty());
        assert_eq!(view.events()[0].event_type, Kind::new("visible.event"));

        let retained_only = snapshot
            .view_for_events(&[], &events, &[])
            .with_verified_prefix_events(vec![events[0].clone()]);
        assert!(retained_only.events().is_empty());
        assert!(!retained_only.is_empty());
        assert_eq!(
            retained_only.verified_prefix_events().map(<[Event]>::len),
            Some(1)
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn observation_view_state_for_none_when_empty() {
        let view = ObservationView::empty();
        let unknown = ProjectionKey::new(EntityId::new());

        assert!(view.state_for(&unknown).is_none());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn observation_view_is_empty_uses_len_for_non_empty_view() {
        let seen = ProjectionKey::new(EntityId::new());
        let snapshot = ObservationSnapshot::from_subscriptions(std::slice::from_ref(&seen), |_| {
            Some(State::new())
        });
        let view = snapshot.view_for(std::slice::from_ref(&seen));

        assert_eq!(view.len(), 1);
        assert!(!view.is_empty());
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn observation_view_coalesces_duplicate_subscription_keys() {
        let key = ProjectionKey::new(EntityId::new());
        let mut state = State::new();
        state.set("ticks", serde_json::json!(3));
        let subscriptions = [key.clone(), key.clone()];
        let snapshot =
            ObservationSnapshot::from_subscriptions(&subscriptions, |_| Some(state.clone()));
        let view = snapshot.view_for(&subscriptions);

        assert_eq!(view.len(), 1);
        assert_eq!(view.state_for(&key), Some(&state));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn observation_snapshot_keeps_tick_state_immutable() {
        let key = ProjectionKey::new(EntityId::new());
        let subscriptions = [key.clone()];
        let mut live_state = State::new();
        live_state.set("ticks", serde_json::json!(3));
        let snapshot =
            ObservationSnapshot::from_subscriptions(&subscriptions, |_| Some(live_state.clone()));
        live_state.set("ticks", serde_json::json!(4));

        let first_driver_view = snapshot.view_for(&subscriptions);
        let second_driver_view = snapshot.view_for(&subscriptions);
        let expected = Some(&serde_json::json!(3));
        assert_eq!(
            first_driver_view
                .state_for(&key)
                .and_then(|state| state.get("ticks")),
            expected
        );
        assert_eq!(
            second_driver_view
                .state_for(&key)
                .and_then(|state| state.get("ticks")),
            expected
        );
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn driver_name() {
        let d = TickDriver {
            entity: EntityId::new(),
            ticks: 0,
        };
        assert_eq!(d.name(), "tick");
        let idle = IdleDriver;
        assert_eq!(idle.name(), "idle");
    }
}
