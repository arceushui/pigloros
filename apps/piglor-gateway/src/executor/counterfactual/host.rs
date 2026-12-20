//! The host `counterfactual-requests` Timeline and the commands that run on it.
//!
//! The Timeline is found by its derived identity, never by its name, and is
//! opened only when the first claim commits. Every function here runs inside
//! one store command on the store worker, so the lookup of a claim's marker
//! and the append it guards are one serialized step.

use pos_core::{
    store::{EventReadBounds, SeqRange},
    CanonicalBytes, ErasureHostErrorV1, Event, EventDraft, Kind, TimelineId,
};
use pos_local_erasure_loader::local_principal::derived_timeline;
use pos_runtime::{ConsentSnapshotReadErrorV1, ErasureExecutionHostV1};
use ulid::Ulid;

use super::{
    rebuild::HostClassificationV1,
    records::{TerminalMarkerV1, MAX_RECORD_BYTES},
};

const TIMELINE_CONTEXT: &str = "pigloros gateway counterfactual requests timeline v1";
/// The name the host Timeline is opened with; it is never looked up by it.
pub const REQUESTS_TIMELINE_NAME: &str = "counterfactual-requests";
/// The Event type of a claim.
pub const REQUEST_EVENT_TYPE: &str = "counterfactual.request.v1";
/// The Event type of a terminal marker.
pub const TERMINAL_EVENT_TYPE: &str = "counterfactual.terminal.v1";

/// The identity of the host-owned `counterfactual-requests` Timeline.
#[must_use]
pub fn counterfactual_requests_timeline() -> TimelineId {
    derived_timeline(TIMELINE_CONTEXT)
}

/// Why a command on the host requests Timeline did not run to its answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestsErrorV1 {
    /// The claim a marker would end is not on the Timeline.
    ClaimMissing,
    /// The Timeline has no room for the append.
    Full,
    /// The marker is outside the bounds of its record.
    Record,
    /// The host refused or failed the command.
    Host(ErasureHostErrorV1),
    /// The fenced read failed.
    Read(ConsentSnapshotReadErrorV1<ErasureHostErrorV1>),
}

impl From<ErasureHostErrorV1> for RequestsErrorV1 {
    fn from(error: ErasureHostErrorV1) -> Self {
        Self::Host(error)
    }
}

impl From<ConsentSnapshotReadErrorV1<ErasureHostErrorV1>> for RequestsErrorV1 {
    fn from(error: ConsentSnapshotReadErrorV1<ErasureHostErrorV1>) -> Self {
        Self::Read(error)
    }
}

/// The host Timeline as one command reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestsScanV1 {
    /// Whether the store records the Timeline.
    pub recorded: bool,
    /// Every Event in Timeline order; empty when the Timeline is not recorded.
    pub events: Vec<Event>,
}

/// What a marker append did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MarkerAppendV1 {
    /// The marker was appended.
    Appended(Event),
    /// The claim already had its first marker; nothing was appended.
    Existing(Event),
}

const fn read_bounds() -> EventReadBounds {
    EventReadBounds::new(MAX_RECORD_BYTES, TERMINAL_EVENT_TYPE.len(), 0, usize::MAX)
}

/// Read the host Timeline by its identity; a store that does not record it holds no claim.
///
/// An Event over the record bounds refuses the whole read.
///
/// # Errors
/// A host or read failure, including an Event over the record bounds.
pub fn scan_requests(host: &mut ErasureExecutionHostV1) -> Result<RequestsScanV1, RequestsErrorV1> {
    let timeline = counterfactual_requests_timeline();
    let recorded = host
        .command_sender()
        .and_then(|mut commands| commands.records_timeline(timeline))?;
    let events = if recorded {
        host.read_fenced(|reads| reads.read_bounded(timeline, SeqRange::all(), read_bounds()))?
    } else {
        Vec::new()
    };
    Ok(RequestsScanV1 { recorded, events })
}

/// Open the host Timeline by its identity when the store does not record it.
///
/// # Errors
/// A host failure.
pub fn open_requests_timeline(host: &mut ErasureExecutionHostV1) -> Result<(), RequestsErrorV1> {
    host.command_sender()
        .and_then(|mut commands| {
            commands.open_root_timeline(counterfactual_requests_timeline(), REQUESTS_TIMELINE_NAME)
        })
        .map(drop)
        .map_err(RequestsErrorV1::from)
}

fn event_with(events: &[Event], id: Ulid) -> Option<&Event> {
    events.iter().find(|event| event.id.inner() == id)
}

fn claim_in(events: &[Event], id: Ulid) -> Result<&Event, RequestsErrorV1> {
    event_with(events, id)
        .filter(|event| event.event_type.as_str() == REQUEST_EVENT_TYPE)
        .ok_or(RequestsErrorV1::ClaimMissing)
}

fn append(
    host: &mut ErasureExecutionHostV1,
    draft: &EventDraft,
    max_events: u64,
) -> Result<Event, RequestsErrorV1> {
    host.command_sender()
        .and_then(|mut commands| {
            commands.append_bounded(
                counterfactual_requests_timeline(),
                std::slice::from_ref(draft),
                max_events,
            )
        })?
        .and_then(|events| events.into_iter().next())
        .ok_or(RequestsErrorV1::Full)
}

/// Append the marker that ends a claim unless the claim already has its first marker.
///
/// The marker takes the claim's entity and names the claim as its cause.
/// `max_events` is the most Events the Timeline may hold after the append.
///
/// # Errors
/// [`RequestsErrorV1::ClaimMissing`] when the claim is not on the Timeline,
/// [`RequestsErrorV1::Record`] for a marker outside its bounds,
/// [`RequestsErrorV1::Full`] when the ceiling refuses the append, and the
/// host and read failures.
pub fn append_terminal_marker(
    host: &mut ErasureExecutionHostV1,
    marker: &TerminalMarkerV1,
    max_events: u64,
) -> Result<MarkerAppendV1, RequestsErrorV1> {
    let payload = marker.to_payload().map_err(|_| RequestsErrorV1::Record)?;
    let scan = scan_requests(host)?;
    let claim = claim_in(&scan.events, marker.claim_event_id)?;
    let classified = HostClassificationV1::of(&scan.events);
    if let Some(existing) = classified
        .marker_of(marker.claim_event_id)
        .and_then(|id| event_with(&scan.events, id))
    {
        return Ok(MarkerAppendV1::Existing(existing.clone()));
    }
    let mut draft = EventDraft::new(
        claim.entity,
        Kind::new(TERMINAL_EVENT_TYPE),
        CanonicalBytes::from_vec(payload),
    );
    draft.causation_id = Some(claim.id);
    append(host, &draft, max_events).map(MarkerAppendV1::Appended)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
