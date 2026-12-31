//! The ADR-142 host reads of a Subject Export build (Redmine #1402, slice S1).
//!
//! The host has no bounded own-segment read, so an `events` member is read
//! through the logical, stitched [`ErasureReadSenderV1::read_bounded`] over
//! `fork_seq + 1 ..= fork_seq + local_head`, inside the member's
//! `with_protected_ancestry_fence(timeline, Export, …)`, and each Event is
//! renumbered back to its local sequence (ADR-142 P10). Only the own segment
//! falls in that range: the parent's prefix ends at `fork_seq`. A Replay
//! result folds the inherited prefix too, read the same way under its own
//! budget.
//!
//! The read never relies on a store bound error. One call asks for at most
//! 256 Events with the `listEvents` per-call bounds, so the call's own totals
//! are never reached, and stops after the Event that brings it to 2 MiB. It
//! then charges the build's own read-byte total and checks the build's own
//! deadline. The caller asks again from the next sequence.

use std::collections::BTreeMap;
use std::time::Instant;

use pos_core::{
    CorrelationId, EntityId, ErasureHostErrorV1, ErasureProtectedOperationV1, Event,
    EventReadBounds, Hash, HostTimelineScopeRowV1, Seq, SeqRange, TimelineId, TimelineMeta,
};

use super::{map_erasure_error, ErasureReadSenderV1, MapStoreErrorV1};
use crate::community_plugin_host::cbor;
use crate::subject_export::{
    export_event_read_cost_v1, ExportReadBudgetV1, ExportReadErrorV1, EXPORT_READ_CALL_BYTES_V1,
    EXPORT_READ_CHUNK_EVENTS_V1,
};

/// The local sequences one chunk spans after its first.
const CHUNK_SPAN: u64 = EXPORT_READ_CHUNK_EVENTS_V1 as u64 - 1;

/// What the store counts for one Event beside its payload and type.
const CHUNK_EVENT_OVERHEAD_BYTES: usize = 64;

/// The largest stored payload one chunk admits.
const CHUNK_PAYLOAD_BYTES: usize = 262_144;
/// The largest stored Event type one chunk admits.
const CHUNK_EVENT_TYPE_BYTES: usize = 65_536;
/// The most Fork links one chunk read traverses.
const CHUNK_FORK_DEPTH: usize = 64;
/// The store's elapsed bound for one chunk read, in microseconds.
const CHUNK_ELAPSED_MICROS: u64 = 5_000_000;

/// The `listEvents` per-call bounds for one chunk (ADR-142 P28).
///
/// The total is the chunk's Event count times the largest payload and type,
/// so the call's own total is never reached; the elapsed bound is the large
/// store constant, never the build's remaining time.
///
/// The four values are the Gateway's `MAX_EVENT_PAYLOAD_BYTES`,
/// `MAX_EVENT_TYPE_BYTES`, `MAX_FORK_DEPTH` and `MAX_EVENTS_READ_TIME_MICROS`
/// (`apps/piglor-gateway/src/lib.rs`), which this crate cannot depend on.
/// S2, the first Gateway caller, must assert that they are equal.
const CHUNK_BOUNDS: EventReadBounds = EventReadBounds::new_with_total_bytes_and_elapsed(
    CHUNK_PAYLOAD_BYTES,
    CHUNK_EVENT_TYPE_BYTES,
    CHUNK_FORK_DEPTH,
    EXPORT_READ_CHUNK_EVENTS_V1,
    EXPORT_READ_CHUNK_EVENTS_V1 * (CHUNK_PAYLOAD_BYTES + CHUNK_EVENT_TYPE_BYTES),
    CHUNK_ELAPSED_MICROS,
)
.with_stop_after_bytes(EXPORT_READ_CALL_BYTES_V1, CHUNK_EVENT_OVERHEAD_BYTES);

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

    /// The Timelines of one subject's export scope, access-frozen ones
    /// included (Redmine #1582, ADR-142 P5, step 7.4).
    ///
    /// The scope is every Timeline `owner` owns and every Fork descendant of
    /// one by `fork_point` lineage, whatever its owner, as the ADR-136
    /// erasure closure selects them, without the Timelines `excluded` names.
    /// A descendant of another owner is part of the scope because ADR-142 D9
    /// puts it in the export; its row carries that owner and the export
    /// closes the field. The rows are in ascending Timeline order. Each says
    /// whether the erasure fence refuses a read of that Timeline with
    /// `AccessFrozen` (`frozen`; any other refusal fails the call) and
    /// whether the store hides it for geographic evidence (`withheld`, the
    /// visibility rule of the generic reads), so the export can pin either as
    /// an unavailable member without reading it. No Event, name or head is
    /// read: such a Timeline contributes its metadata row only, which the
    /// erasure fence and the geographic rule otherwise hide from
    /// [`Self::timelines`].
    ///
    /// The Timelines before `from` are left out after the lineage is
    /// followed. At most `maximum + 1` rows come back, so a longer answer than
    /// `maximum` tells the caller the scope is over its bound. Only the output
    /// is bounded, and a row is fixed-size metadata: the cost is that of
    /// scanning every Timeline of the store, so `maximum` is no bound on work;
    /// the fence and the geographic rule run only on the selected rows. The
    /// read is host-only: the store accepts it only with a permit minted from
    /// the host's own gate, no Gateway route, client or plugin reaches it, and
    /// the installed inventory is not consulted because the fence itself
    /// decides frozen.
    ///
    /// # Errors
    /// A payload-free host error for a stale sender or a failed store read.
    pub fn export_subject_timeline_scope(
        &mut self,
        owner: EntityId,
        excluded: &[TimelineId],
        from: Option<TimelineId>,
        maximum: usize,
    ) -> Result<Vec<HostTimelineScopeRowV1>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let permit = self.host.gate.host_timeline_read_permit();
        self.host
            .store
            .host_store()
            .list_subject_timeline_scope_for_host(&permit, owner, excluded, from, maximum)
            .map_store_error()
    }

    /// The export claim of `entity` on the `exports` Timeline, if any.
    ///
    /// # Errors
    /// A payload-free host error for a stale sender or a failed store read.
    pub fn export_claim_by_entity(
        &mut self,
        timeline: TimelineId,
        entity: EntityId,
    ) -> Result<Option<Event>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .read_export_claim_by_entity(timeline, entity)
            .map_store_error()
    }

    /// The follow-on claim of one correlation on the `exports` Timeline.
    ///
    /// # Errors
    /// A payload-free host error for a stale sender or a failed store read.
    pub fn export_claim_by_correlation(
        &mut self,
        timeline: TimelineId,
        correlation: CorrelationId,
    ) -> Result<Option<Event>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .read_export_claim_by_correlation(timeline, correlation)
            .map_store_error()
    }

    /// The number of first-volume claims on the `exports` Timeline, at most
    /// `maximum + 1`.
    ///
    /// # Errors
    /// A payload-free host error for a stale sender or a failed store read.
    pub fn export_request_count(
        &mut self,
        timeline: TimelineId,
        maximum: usize,
    ) -> Result<usize, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .count_export_requests(timeline, maximum)
            .map_store_error()
    }

    /// The highest data key epoch of every person that has a key row, from
    /// which the identities that carry an epoch follow. No key is read.
    ///
    /// # Errors
    /// A payload-free host error for a stale sender or a failed store read.
    pub fn person_key_epochs(&mut self) -> Result<BTreeMap<EntityId, u64>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        self.host
            .store
            .host_store()
            .person_key_epochs()
            .map_store_error()
    }

    /// The Timelines whose name starts with `prefix`, access-frozen ones
    /// included, which [`Self::timelines`] hides. Only identities are read,
    /// so an export can leave a kind of Timeline out by its name.
    ///
    /// # Errors
    /// A payload-free host error for a stale sender or a failed store read.
    pub fn timeline_ids_with_name_prefix(
        &mut self,
        prefix: &str,
    ) -> Result<Vec<TimelineId>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let permit = self.host.gate.host_timeline_read_permit();
        self.host
            .store
            .host_store()
            .timeline_ids_with_name_prefix(&permit, prefix)
            .map_store_error()
    }

    /// The owner recorded for `timeline`, also for one that an erasure has
    /// frozen. No content is read.
    ///
    /// # Errors
    /// A payload-free host error for a stale sender or a failed store read.
    pub fn recorded_timeline_owner(
        &mut self,
        timeline: TimelineId,
    ) -> Result<Option<EntityId>, ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation)?;
        let permit = self.host.gate.host_timeline_read_permit();
        self.host
            .store
            .host_store()
            .recorded_timeline_owner(&permit, timeline)
            .map_store_error()
    }

    /// The chain hash of `parent` at `fork_seq`, a Fork's parent cut digest.
    ///
    /// It opens no host ancestry fence of its own. The store adapters'
    /// `chain_hash_at` opens its own `Export` read fence on `parent`, so a
    /// frozen parent is refused also when this is called outside any host
    /// fence.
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

    /// Read one call of an `events` member's own segment, from local
    /// sequence `first` up to `local_head`.
    ///
    /// The read runs inside `meta`'s `Export` ancestry fence. It never reads
    /// the parent's chain hash. The call is charged and then checks the
    /// deadline, so a member with `local_head` 0 reads no Event and checks
    /// nothing. The Events come back with local sequences, and the answer is
    /// shorter than asked once it holds 2 MiB.
    ///
    /// # Errors
    /// [`ExportReadErrorV1::Host`] when the fence or a store read refuses,
    /// [`ErasureHostErrorV1::AccessFrozen`] for a frozen member or ancestor;
    /// [`ExportReadErrorV1::Consent`] when the consent authority refuses
    /// inside the fence's interval, before any Event is read;
    /// [`ExportReadErrorV1::Incomplete`] when the answer holds fewer Events
    /// than it spans below 2 MiB; [`ExportReadErrorV1::ReadBytesExceeded`]
    /// when the call's read bytes pass the budget;
    /// [`ExportReadErrorV1::DeadlineExceeded`] once the budget's deadline has
    /// passed.
    pub fn read_export_timeline_member(
        &mut self,
        meta: &TimelineMeta,
        first: u64,
        local_head: u64,
        budget: &mut ExportReadBudgetV1,
    ) -> Result<Vec<Event>, ExportReadErrorV1> {
        let offset = export_fork_seq(meta);
        self.export_fenced_events(meta.id, offset, (first, local_head), budget)
    }

    /// Read one call of a Fork's inherited Events, from logical sequence
    /// `first` up to its Fork point, inside the same `Export` ancestry fence
    /// as a member.
    ///
    /// A root inherits none. The Events come back with their logical
    /// sequences.
    ///
    /// # Errors
    /// The refusals of [`Self::read_export_timeline_member`].
    pub fn read_export_inherited_history(
        &mut self,
        meta: &TimelineMeta,
        first: u64,
        budget: &mut ExportReadBudgetV1,
    ) -> Result<Vec<Event>, ExportReadErrorV1> {
        self.export_fenced_events(meta.id, 0, (first, export_fork_seq(meta)), budget)
    }

    /// The Events `first ..= last` after logical sequence `offset`, fenced for
    /// export and renumbered from `offset`, or as many as one call holds.
    fn export_fenced_events(
        &mut self,
        timeline: TimelineId,
        offset: u64,
        span: (u64, u64),
        budget: &mut ExportReadBudgetV1,
    ) -> Result<Vec<Event>, ExportReadErrorV1> {
        let mut read = Err(ExportReadErrorV1::Incomplete);
        let fenced = self.with_protected_ancestry_fence(
            timeline,
            ErasureProtectedOperationV1::Export,
            &mut |sender| {
                read = sender
                    .require_consent_in_interval()
                    .map_err(ExportReadErrorV1::Consent)
                    .and_then(|()| sender.export_call_events(timeline, offset, span, budget));
            },
        );
        fenced.map_err(ExportReadErrorV1::Host).and(read)
    }

    fn export_call_events(
        &mut self,
        timeline: TimelineId,
        offset: u64,
        (first, last): (u64, u64),
        budget: &mut ExportReadBudgetV1,
    ) -> Result<Vec<Event>, ExportReadErrorV1> {
        if first > last {
            return Ok(Vec::new());
        }
        let last = last.min(first.saturating_add(CHUNK_SPAN));
        let range = SeqRange {
            from: Seq::from_u64(offset.saturating_add(first)),
            to: Some(Seq::from_u64(offset.saturating_add(last))),
        };
        let events = self
            .read_bounded(timeline, range, CHUNK_BOUNDS)
            .map_err(ExportReadErrorV1::Host)?;
        charge_export_call(budget, &events, last - first + 1)?;
        Ok(events
            .into_iter()
            .map(|event| export_local_event(event, offset))
            .collect())
    }
}

/// The full logical history of the Timeline `meta`: its `inherited` Events
/// and then its `own` ones, which have local sequences, so the whole answer
/// is in Timeline Order.
#[must_use]
pub fn export_logical_history_v1(
    meta: &TimelineMeta,
    mut inherited: Vec<Event>,
    own: Vec<Event>,
) -> Vec<Event> {
    let fork_seq = export_fork_seq(meta);
    inherited.extend(
        own.into_iter()
            .map(|event| export_logical_event(event, fork_seq)),
    );
    inherited
}

/// The parent sequence a Fork was cut at, 0 for a root.
fn export_fork_seq(meta: &TimelineMeta) -> u64 {
    meta.fork_point.map_or(0, |(_, fork_seq)| fork_seq.as_u64())
}

/// Charge one call that spans `expected` sequences to the build's budget.
fn charge_export_call(
    budget: &mut ExportReadBudgetV1,
    events: &[Event],
    expected: u64,
) -> Result<(), ExportReadErrorV1> {
    let cost = events
        .iter()
        .map(export_event_read_cost_v1)
        .fold(0, u64::saturating_add);
    let answered =
        cbor::length(events.len()) == expected || cost >= cbor::length(EXPORT_READ_CALL_BYTES_V1);
    let remaining = budget.remaining_read_bytes.checked_sub(cost);
    match (answered, remaining) {
        (false, _) => Err(ExportReadErrorV1::Incomplete),
        (true, None) => Err(ExportReadErrorV1::ReadBytesExceeded),
        (true, Some(remaining)) => {
            budget.remaining_read_bytes = remaining;
            check_export_deadline(budget)
        }
    }
}

fn check_export_deadline(budget: &ExportReadBudgetV1) -> Result<(), ExportReadErrorV1> {
    check_export_deadline_at(budget, Instant::now())
}

/// The deadline check at instant `now`: the deadline itself has passed.
fn check_export_deadline_at(
    budget: &ExportReadBudgetV1,
    now: Instant,
) -> Result<(), ExportReadErrorV1> {
    (now < budget.deadline)
        .then_some(())
        .ok_or(ExportReadErrorV1::DeadlineExceeded)
}

const fn export_local_event(mut event: Event, offset: u64) -> Event {
    event.seq = Seq::from_u64(event.seq.as_u64().saturating_sub(offset));
    event
}

const fn export_logical_event(mut event: Event, offset: u64) -> Event {
    event.seq = Seq::from_u64(event.seq.as_u64().saturating_add(offset));
    event
}

#[cfg(any(test, feature = "test-support"))]
impl super::ErasureExecutionHostV1 {
    /// Raise the redaction generation on the store's own connection, for
    /// tests.
    ///
    /// The commit is one fixed effect, so a second call raises nothing.
    ///
    /// # Errors
    /// Returns a payload-free error when the effect cannot be committed.
    pub fn raise_redaction_generation_for_test(&mut self) -> Result<(), ErasureHostErrorV1> {
        use pos_core::{
            ErasureReferenceV1, LocalErasureCacheGenerationV1, LocalOwnerEffectV1,
            LocalOwnerResultBindingV1, PreparedLocalOwnerEffectV1,
        };

        let reference = |seed: u8| ErasureReferenceV1::from_digest([seed; 32]);
        let record = LocalErasureCacheGenerationV1 {
            request: reference(1),
            scope_commitment: reference(2),
            generation: 2,
        };
        let binding = LocalOwnerResultBindingV1 {
            request: reference(1),
            attempt: reference(3),
            obligation: reference(4),
            command: reference(5),
            owner_ref: reference(6),
            error: None,
        };
        record
            .to_canonical_cbor()
            .and_then(|bytes| {
                let effect = LocalOwnerEffectV1::CacheGeneration(bytes);
                PreparedLocalOwnerEffectV1::new(effect, binding)
            })
            .and_then(|prepared| self.store.host_store().commit_local_owner_effect(prepared))
            .map(drop)
            .or(Err(ErasureHostErrorV1::AdapterFailure))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
