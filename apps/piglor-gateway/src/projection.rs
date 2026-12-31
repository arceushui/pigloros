//! The on-demand Projection read, Gateway side.
//!
//! A Projection cut is the fold of the committed prefix of a root Timeline
//! up to `at_seq`, through a fresh World reducer. The read classifies the
//! Timeline in one store command, folds the prefix in chunks, one store
//! command each, and answers one page of the cut. A fold either sees the
//! whole prefix or answers nothing: no partial page is ever returned.
//!
//! The fold keeps its own running byte total and deadline. A host answers
//! every bound error of a store read as an internal failure, so each chunk
//! is read under bounds no chunk can exceed and the totals are checked
//! between chunks. [`crate::projection::route`] serves it.

use std::{
    future::Future,
    time::{Duration, Instant},
};

use pos_core::{
    store::{EventReadBounds, SeqRange},
    CoreError, EntityId, Event, Seq, TimelineId,
};
use pos_plugin_world::WorldReducer;
use pos_state::{ProjectionFoldV1, ProjectionPageLimitV1, ProjectionPageV1};

use crate::{
    executor::StoreExecutorError, mode_profile::GatewayProducedUnderV1,
    operation::GatewayOperationPermitV1, Gateway, GatewayError, MAX_EVENTS_READ_TIME_MICROS,
    MAX_EVENT_PAYLOAD_BYTES, MAX_EVENT_TYPE_BYTES, MAX_FORK_DEPTH,
};

pub mod route;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;

/// The most payload and type bytes one fold reads (`projection_fold_bytes`).
pub(crate) const MAX_PROJECTION_FOLD_BYTES: usize = 16 * 1024 * 1024;
/// The most time one fold takes, reads and reducer together.
pub(crate) const MAX_PROJECTION_FOLD_TIME: Duration =
    Duration::from_micros(MAX_EVENTS_READ_TIME_MICROS);
/// The most Events one chunk of the prefix holds.
pub(crate) const MAX_PROJECTION_CHUNK_EVENTS: usize = 1_000;
/// The most payload and type bytes one stored Event holds.
pub(crate) const MAX_EVENT_BYTES: usize = MAX_EVENT_PAYLOAD_BYTES + MAX_EVENT_TYPE_BYTES;

/// The budgets of one fold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProjectionBudgetsV1 {
    /// The payload and type bytes the fold may read in all.
    pub(crate) bytes: usize,
    /// The time the fold may take in all.
    pub(crate) time: Duration,
    /// The most Events one chunk holds.
    pub(crate) chunk_events: usize,
}

impl Default for ProjectionBudgetsV1 {
    fn default() -> Self {
        Self {
            bytes: MAX_PROJECTION_FOLD_BYTES,
            time: MAX_PROJECTION_FOLD_TIME,
            chunk_events: MAX_PROJECTION_CHUNK_EVENTS,
        }
    }
}

/// One `getProjection` request after its route checks.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProjectionRequestV1 {
    /// The Timeline to fold.
    pub(crate) timeline_id: TimelineId,
    /// The cut; the Timeline's Logical Head when absent.
    pub(crate) at_seq: Option<Seq>,
    /// The entity the page starts after.
    pub(crate) after: Option<EntityId>,
    /// The most entries the page holds.
    pub(crate) limit: ProjectionPageLimitV1,
}

/// One page of a Projection cut.
#[derive(Debug)]
pub(crate) struct ProjectionV1 {
    /// The folded Timeline.
    pub(crate) timeline_id: TimelineId,
    /// The cut.
    pub(crate) at_seq: Seq,
    /// The committed generation of a counterfactual Fork, 0 for a root.
    pub(crate) generation: u64,
    /// The page, with the roots of the whole cut.
    pub(crate) page: ProjectionPageV1,
    /// Whether the actor may see the values of the entries.
    pub(crate) values_shown: bool,
    /// The execution-mode binding current when the page was computed.
    pub(crate) mode: GatewayProducedUnderV1,
}

/// The cut `requested`, or the head when none is requested.
///
/// # Errors
/// [`GatewayError::ResourceUnavailable`] for a cut above the head: it does
/// not exist yet.
fn cut_of(head: Seq, requested: Option<Seq>) -> Result<Seq, GatewayError> {
    match requested {
        None => Ok(head),
        Some(seq) if seq <= head => Ok(seq),
        Some(_) => Err(GatewayError::ResourceUnavailable),
    }
}

/// The microseconds of `time`, saturating.
fn micros_of(time: Duration) -> u64 {
    u64::try_from(time.as_micros()).unwrap_or(u64::MAX)
}

/// The failure of a store command of a fold with the time budget `time`: a
/// command that outlived the executor deadline is the read's own time
/// failure.
fn projection_read_error(error: StoreExecutorError, time: Duration) -> GatewayError {
    match error {
        StoreExecutorError::DeadlineExceeded => GatewayError::EventReadTimeExceeded {
            maximum_micros: micros_of(time),
        },
        other => other.into(),
    }
}

/// The payload and type bytes of `events`.
fn event_bytes(events: &[Event]) -> usize {
    events
        .iter()
        .map(|event| event.payload.as_slice().len() + event.event_type.as_str().len())
        .sum()
}

/// The whole microseconds of `time` left after `elapsed`: a read is never
/// started under a zero bound.
fn time_left_micros(time: Duration, elapsed: Duration) -> u64 {
    micros_of(time.saturating_sub(elapsed))
}

/// The fold's time failure under the budget `time`.
fn time_failure(time: Duration) -> GatewayError {
    GatewayError::EventReadTimeExceeded {
        maximum_micros: micros_of(time),
    }
}

/// The refusal of a fold that read `bytes` in `elapsed`, if it overran its
/// budgets; the byte budget is checked first.
fn fold_overrun(
    bytes: usize,
    elapsed: Duration,
    budgets: &ProjectionBudgetsV1,
) -> Option<GatewayError> {
    if bytes > budgets.bytes {
        Some(GatewayError::ProjectionFoldTooLarge {
            maximum: budgets.bytes,
        })
    } else if time_left_micros(budgets.time, elapsed) == 0 {
        Some(time_failure(budgets.time))
    } else {
        None
    }
}

/// The Events of the next chunk, as many as the bytes left can hold in the
/// worst case plus one, so no chunk can exceed the bounds it is read under.
fn chunk_events_for(budgets: &ProjectionBudgetsV1, read: usize) -> usize {
    let left = budgets.bytes.saturating_sub(read);
    budgets.chunk_events.max(1).min(left / MAX_EVENT_BYTES + 1)
}

/// One fold in progress: the prefix read so far and what it cost. `elapsed`
/// is the time the whole read has taken.
struct ProjectionRunV1<E> {
    fold: ProjectionFoldV1,
    at_seq: u64,
    next_from: Option<u64>,
    read: usize,
    elapsed: E,
    budgets: ProjectionBudgetsV1,
}

impl<E: Fn() -> Duration> ProjectionRunV1<E> {
    /// A fold of the cut `at_seq` whose time is measured by `elapsed`.
    fn start(at_seq: Seq, budgets: ProjectionBudgetsV1, elapsed: E) -> Self {
        Self {
            fold: ProjectionFoldV1::for_projection_cut_v1(Box::new(WorldReducer), at_seq),
            at_seq: at_seq.as_u64(),
            next_from: Some(1),
            read: 0,
            elapsed,
            budgets,
        }
    }

    /// The refusal of a fold that has overrun a budget so far.
    fn check(&self) -> Result<(), GatewayError> {
        fold_overrun(self.read, (self.elapsed)(), &self.budgets).map_or(Ok(()), Err)
    }

    /// The range and read bounds of the next chunk; `None` once the whole
    /// prefix is read. The clock is sampled once: the bound is the time that
    /// sample leaves.
    ///
    /// # Errors
    /// The time failure when less than a microsecond is left.
    fn next_chunk(&mut self) -> Result<Option<(SeqRange, EventReadBounds)>, GatewayError> {
        let Some(from) = self.next_from.filter(|from| *from <= self.at_seq) else {
            return Ok(None);
        };
        let left = time_left_micros(self.budgets.time, (self.elapsed)());
        if left == 0 {
            return Err(time_failure(self.budgets.time));
        }
        let events = chunk_events_for(&self.budgets, self.read);
        let span = u64::try_from(events.saturating_sub(1)).unwrap_or(u64::MAX);
        let to = from.saturating_add(span).min(self.at_seq);
        self.next_from = to.checked_add(1);
        let range = SeqRange {
            from: Seq::from_u64(from),
            to: Some(Seq::from_u64(to)),
        };
        let bounds = EventReadBounds::new_with_total_bytes_and_elapsed(
            MAX_EVENT_PAYLOAD_BYTES,
            MAX_EVENT_TYPE_BYTES,
            MAX_FORK_DEPTH,
            events,
            events.saturating_mul(MAX_EVENT_BYTES),
            left,
        );
        Ok(Some((range, bounds)))
    }

    /// The failure of a chunk read: past the time budget a read that failed
    /// is the fold's time failure, except a frozen Timeline.
    fn read_failure(&self, error: GatewayError) -> GatewayError {
        let frozen = matches!(error, GatewayError::Store(CoreError::ErasureAccessFrozen));
        if frozen || time_left_micros(self.budgets.time, (self.elapsed)()) > 0 {
            error
        } else {
            time_failure(self.budgets.time)
        }
    }

    /// Count and fold one chunk.
    ///
    /// # Errors
    /// The budget refusal when the chunk overran the bytes or the time, and
    /// an internal failure for a chunk out of Timeline Order.
    fn absorb(&mut self, events: &[Event]) -> Result<(), GatewayError> {
        self.read = self.read.saturating_add(event_bytes(events));
        self.check()?;
        self.fold
            .fold_projection_chunk_v1(events)
            .map_err(|_| GatewayError::StoreExecutorUnhealthy)?;
        self.check()
    }
}

/// Fold the committed prefix up to `at_seq`, reading each chunk with `read`;
/// the time budget runs from `started`.
///
/// # Errors
/// The failure of a read, and the refusal of a chunk that overran a budget
/// or is out of Timeline Order.
pub(crate) async fn fold_chunks<R, F>(
    at_seq: Seq,
    budgets: ProjectionBudgetsV1,
    started: Instant,
    mut read: R,
) -> Result<ProjectionFoldV1, GatewayError>
where
    R: FnMut(SeqRange, EventReadBounds) -> F,
    F: Future<Output = Result<Vec<Event>, GatewayError>>,
{
    let mut run = ProjectionRunV1::start(at_seq, budgets, move || started.elapsed());
    while let Some((range, bounds)) = run.next_chunk()? {
        let events = read(range, bounds)
            .await
            .map_err(|error| run.read_failure(error))?;
        run.absorb(&events)?;
    }
    Ok(run.fold)
}

impl Gateway {
    /// Read one page of a Projection cut under the permit of the actor's
    /// `timeline.projection.read` decision.
    ///
    /// # Errors
    /// [`GatewayError::ResourceUnavailable`] for a host Timeline, an unknown
    /// Timeline, a Fork the caller may not project and a cut above the head;
    /// [`GatewayError::AuthorizationDenied`] for the caller's own Fork with a
    /// revoked or missing consent; a frozen Timeline is
    /// `ErasureAccessFrozen`; [`GatewayError::ProjectionFoldTooLarge`] and
    /// [`GatewayError::EventReadTimeExceeded`] for a fold over its budgets.
    pub(crate) async fn read_projection(
        &self,
        permit: GatewayOperationPermitV1,
        request: ProjectionRequestV1,
    ) -> Result<ProjectionV1, GatewayError> {
        self.read_projection_within(permit, request, ProjectionBudgetsV1::default())
            .await
    }

    /// [`Self::read_projection`] under `budgets`.
    pub(crate) async fn read_projection_within(
        &self,
        permit: GatewayOperationPermitV1,
        request: ProjectionRequestV1,
        budgets: ProjectionBudgetsV1,
    ) -> Result<ProjectionV1, GatewayError> {
        let started = Instant::now();
        let (permit, timeline, fork) = self
            .projectable_timeline(permit, request.timeline_id)
            .await?;
        let mode = self.projection_mode(budgets.time).await?;
        let (at_seq, generation) = self
            .projection_cut(timeline, fork, request.at_seq, budgets.time)
            .await?;
        let fold = fold_chunks(at_seq, budgets, started, |range, bounds| {
            self.projection_chunk(timeline, range, bounds, budgets.time)
        })
        .await?;
        let values_shown = permit.covers_world_actions(self.authorization.as_deref(), timeline);
        // The permit holds the authority fence through the whole fold.
        drop(permit);
        Ok(ProjectionV1 {
            timeline_id: timeline,
            at_seq,
            generation,
            page: fold.projection_page_v1(request.after, request.limit),
            values_shown,
            mode,
        })
    }

    /// The Timeline a Projection may read for `asked`, and whether it is the
    /// caller's own counterfactual Fork. A refused Fork releases `permit`
    /// before the refusal is recorded.
    async fn projectable_timeline(
        &self,
        permit: GatewayOperationPermitV1,
        asked: TimelineId,
    ) -> Result<(GatewayOperationPermitV1, TimelineId, bool), GatewayError> {
        #[cfg(target_os = "linux")]
        let fork = match self.projects_fork(&permit, asked).await {
            Ok(fork) => fork,
            Err(refusal) => {
                drop(permit);
                return Err(self.answer_fork_refusal(refusal).await);
            }
        };
        // No counterfactual Timeline exists without the executor.
        #[cfg(not(target_os = "linux"))]
        let fork = false;
        self.listable_timeline(asked, fork.then_some(asked))
            .map(|timeline| (permit, timeline, fork))
    }

    /// The cut of a read of `timeline` and the generation it is at, classified
    /// in one store command.
    async fn projection_cut(
        &self,
        timeline: TimelineId,
        fork: bool,
        requested: Option<Seq>,
        time: Duration,
    ) -> Result<(Seq, u64), GatewayError> {
        let (head, generation) = self
            .store
            .projection_head(timeline, fork)
            .await
            .map_err(|error| projection_read_error(error, time))?
            .ok_or(GatewayError::ResourceUnavailable)?;
        cut_of(head, requested)
            .inspect(|at_seq| {
                let behind = head.as_u64().saturating_sub(at_seq.as_u64());
                self.telemetry.projection_lag(behind);
            })
            .map(|at_seq| (at_seq, generation))
    }

    /// The Events of one chunk, read through the Timeline's erasure fence.
    pub(crate) async fn projection_chunk(
        &self,
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
        time: Duration,
    ) -> Result<Vec<Event>, GatewayError> {
        self.store
            .read_page(timeline, range, bounds, None)
            .await
            .map(|page| page.events)
            .map_err(|error| projection_read_error(error, time))
    }

    /// The execution-mode binding current now.
    async fn projection_mode(
        &self,
        time: Duration,
    ) -> Result<GatewayProducedUnderV1, GatewayError> {
        self.store
            .produced_under(None)
            .await
            .map_err(|error| projection_read_error(error, time))?
            .ok_or(GatewayError::StoreExecutorUnhealthy)
    }
}
