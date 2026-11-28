//! The ADR-142 host reads of a Subject Export build (Redmine #1402, slice S1).
//!
//! The host has no bounded own-segment read, so an `events` member is read
//! through the logical, stitched [`ErasureReadSenderV1::read_bounded`] over
//! `fork_seq + 1 ..= fork_seq + local_head`, inside the member's
//! `with_protected_ancestry_fence(timeline, Export, …)`, and each Event is
//! renumbered back to its local sequence (ADR-142 P10). Only the own segment
//! falls in that range: the parent's prefix ends at `fork_seq`.
//!
//! The read never relies on a store bound error. It asks for at most 256
//! Events per call with the `listEvents` per-call bounds, so the call's own
//! totals are never reached, and after every chunk it charges the build's
//! own read-byte total and checks the build's own deadline (ADR-142 P28).

use std::time::Instant;

use pos_core::{
    ErasureHostErrorV1, ErasureProtectedOperationV1, Event, EventReadBounds, Hash, Seq, SeqRange,
    TimelineId, TimelineMeta,
};

use super::{map_erasure_error, ErasureReadSenderV1, MapStoreErrorV1};
use crate::community_plugin_host::cbor;
use crate::subject_export::{
    ExportReadBudgetV1, ExportReadErrorV1, ExportTimelineReadV1, EXPORT_READ_CHUNK_EVENTS_V1,
    EXPORT_READ_EVENT_OVERHEAD_V1,
};

/// The local sequences one chunk spans after its first: 256 Events in all.
const CHUNK_SPAN: u64 = 255;

/// The `listEvents` per-call bounds for one chunk of 256 Events: 256 KiB
/// payloads, 64 KiB Event types, 64 Fork links, a total of 256 × 320 KiB
/// that the chunk cannot reach, and the 5-second store elapsed bound.
const CHUNK_BOUNDS: EventReadBounds = EventReadBounds::new_with_total_bytes_and_elapsed(
    262_144,
    65_536,
    64,
    EXPORT_READ_CHUNK_EVENTS_V1,
    83_886_080,
    5_000_000,
);

impl ErasureReadSenderV1<'_> {
    /// The store's redaction generation (ADR-136 follow-up F2, ADR-142 P37).
    ///
    /// # Errors
    /// A payload-free host error for a stale sender or a store that cannot
    /// read its generation.
    pub fn export_redaction_generation(&mut self) -> Result<u64, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .redaction_generation()
            .map_err(map_erasure_error)
    }

    /// The chain hash of `parent` at `fork_seq`, field 7 of a Fork's `EXE1`.
    ///
    /// It opens no fence of its own: a build calls it inside the child's
    /// `Export` ancestry fence, whose ancestry includes `parent` (ADR-142 P10).
    ///
    /// # Errors
    /// A payload-free host error for a stale sender or a failed store read.
    pub fn export_chain_hash_at(
        &mut self,
        parent: TimelineId,
        fork_seq: Seq,
    ) -> Result<Hash, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .chain_hash_at(parent, fork_seq)
            .map_store_error()
    }

    /// Read one `events` member's own segment up to `local_head` (ADR-142 P10).
    ///
    /// The read runs inside `meta`'s `Export` ancestry fence. For a Fork it
    /// first reads the parent's chain hash at the Fork point; a member with
    /// `local_head` 0 reads no Event. The Events come back with local
    /// sequences from 1.
    ///
    /// # Errors
    /// [`ExportReadErrorV1::Host`] when the fence or a store read refuses,
    /// [`ErasureHostErrorV1::AccessFrozen`] for a frozen member or ancestor;
    /// [`ExportReadErrorV1::Incomplete`] when a chunk holds fewer Events than
    /// it spans; [`ExportReadErrorV1::ReadBytesExceeded`] when the chunk's
    /// read bytes pass the budget; [`ExportReadErrorV1::DeadlineExceeded`]
    /// once the budget's deadline has passed.
    pub fn read_export_timeline_member(
        &mut self,
        meta: &TimelineMeta,
        local_head: u64,
        budget: &mut ExportReadBudgetV1,
    ) -> Result<ExportTimelineReadV1, ExportReadErrorV1> {
        let mut read = Err(ExportReadErrorV1::Incomplete);
        let fenced = self.with_protected_ancestry_fence(
            meta.id,
            ErasureProtectedOperationV1::Export,
            &mut |sender| read = sender.export_member_events(meta, local_head, budget),
        );
        fenced.map_err(ExportReadErrorV1::Host).and(read)
    }

    fn export_member_events(
        &mut self,
        meta: &TimelineMeta,
        local_head: u64,
        budget: &mut ExportReadBudgetV1,
    ) -> Result<ExportTimelineReadV1, ExportReadErrorV1> {
        let parent_fork_hash = self.export_parent_hash(meta.fork_point, budget)?;
        let offset = meta.fork_point.map_or(0, |(_, fork_seq)| fork_seq.as_u64());
        let mut events = Vec::new();
        for first in (1..=local_head).step_by(EXPORT_READ_CHUNK_EVENTS_V1) {
            let last = local_head.min(first.saturating_add(CHUNK_SPAN));
            let range = SeqRange {
                from: Seq::from_u64(offset.saturating_add(first)),
                to: Some(Seq::from_u64(offset.saturating_add(last))),
            };
            let chunk = self
                .read_bounded(meta.id, range, CHUNK_BOUNDS)
                .map_err(ExportReadErrorV1::Host)?;
            charge_export_chunk(budget, &chunk, last - first + 1)?;
            events.extend(
                chunk
                    .into_iter()
                    .map(|event| export_local_event(event, offset)),
            );
        }
        Ok(ExportTimelineReadV1 {
            events,
            parent_fork_hash,
        })
    }

    fn export_parent_hash(
        &mut self,
        fork_point: Option<(TimelineId, Seq)>,
        budget: &ExportReadBudgetV1,
    ) -> Result<Option<Hash>, ExportReadErrorV1> {
        let hash = fork_point
            .map(|(parent, fork_seq)| self.export_chain_hash_at(parent, fork_seq))
            .transpose()
            .map_err(ExportReadErrorV1::Host)?;
        check_export_deadline(budget)?;
        Ok(hash)
    }
}

/// Charge one chunk that spans `expected` sequences to the build's budget.
fn charge_export_chunk(
    budget: &mut ExportReadBudgetV1,
    chunk: &[Event],
    expected: u64,
) -> Result<(), ExportReadErrorV1> {
    let cost = chunk
        .iter()
        .map(export_read_cost)
        .fold(0, u64::saturating_add);
    let remaining = budget.remaining_read_bytes.checked_sub(cost);
    match (cbor::length(chunk.len()) == expected, remaining) {
        (false, _) => Err(ExportReadErrorV1::Incomplete),
        (true, None) => Err(ExportReadErrorV1::ReadBytesExceeded),
        (true, Some(remaining)) => {
            budget.remaining_read_bytes = remaining;
            check_export_deadline(budget)
        }
    }
}

/// The read bytes of one Event: its stored payload and type, plus 64.
fn export_read_cost(event: &Event) -> u64 {
    cbor::length(event.payload.len() + event.event_type.as_str().len())
        .saturating_add(EXPORT_READ_EVENT_OVERHEAD_V1)
}

fn check_export_deadline(budget: &ExportReadBudgetV1) -> Result<(), ExportReadErrorV1> {
    (Instant::now() < budget.deadline)
        .then_some(())
        .ok_or(ExportReadErrorV1::DeadlineExceeded)
}

const fn export_local_event(mut event: Event, offset: u64) -> Event {
    event.seq = Seq::from_u64(event.seq.as_u64().saturating_sub(offset));
    event
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
