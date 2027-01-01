//! The fold of one Timeline's full history, in steps, for the results of a new
//! export and for a Replay.
//!
//! The inherited Events are read a call at a time and the history is folded at
//! most one share per step. The last step reads the Snapshot under the erasure
//! fence; encoding it is left to a caller that does not hold the store worker.

use std::time::Instant;

use pos_conformance::{
    ExportTimelineFoldV1, ExportTimelineResultErrorV1, ExportTimelineResultV1,
    ExportTimelineSnapshotV1,
};
use pos_core::TimelineMeta;
use pos_runtime::{
    export_logical_history_v1, ErasureExecutionHostV1, ExportReadBudgetV1, ExportReadErrorV1,
    ExportReplayReducersV1, EXPORT_READ_CALL_BYTES_V1,
};

use super::{
    build::{OpenedEventsV1, EXPORT_STEP_EVENTS},
    export_deadline_check, ExportResult,
};
use crate::subject_export::SubjectExportFailureV1;

/// Whether a part of a fold that must stop at `deadline` may still run.
pub(crate) fn before_deadline(deadline: Instant) -> bool {
    export_deadline_check(deadline, Instant::now()).is_ok()
}

/// Why a step of a fold has no result.
#[derive(Debug)]
pub(crate) enum TimelineFoldErrorV1 {
    Read(ExportReadErrorV1),
    Fold(ExportTimelineResultErrorV1),
}

/// The fold of one Timeline between two of its steps.
pub(crate) struct TimelineFoldV1 {
    meta: TimelineMeta,
    ancestry: Vec<TimelineMeta>,
    /// The inherited Events while they are read, then the full history.
    history: OpenedEventsV1,
    /// The Timeline's own Events, until the history is whole.
    own: OpenedEventsV1,
    /// The logical sequence of the next inherited Event.
    next: u64,
    reducers: ExportReplayReducersV1,
    fold: Option<Box<ExportTimelineFoldV1>>,
    /// The Snapshot of the folded history, from the last step.
    snapshot: Option<Box<ExportTimelineSnapshotV1>>,
}

/// A history that was folded, with its result.
pub(crate) struct FoldedTimelineV1 {
    pub(crate) meta: TimelineMeta,
    pub(crate) ancestry: Vec<TimelineMeta>,
    pub(crate) history: OpenedEventsV1,
    pub(crate) result: Result<ExportTimelineResultV1, ExportTimelineResultErrorV1>,
}

impl TimelineFoldV1 {
    /// The fold of the Timeline `ancestry` starts at, whose own Events are
    /// `own`.
    ///
    /// # Errors
    /// The internal-failure arm for an empty ancestry.
    pub(crate) fn new(
        ancestry: Vec<TimelineMeta>,
        own: OpenedEventsV1,
        reducers: ExportReplayReducersV1,
    ) -> ExportResult<Self> {
        ancestry
            .first()
            .cloned()
            .ok_or(SubjectExportFailureV1::Internal)
            .map(|meta| Self {
                meta,
                ancestry,
                history: OpenedEventsV1::default(),
                own,
                next: 1,
                reducers,
                fold: None,
                snapshot: None,
            })
    }

    pub(crate) const fn timeline(&self) -> pos_core::TimelineId {
        self.meta.id
    }

    /// Do one command's share: read inherited Events, then fold, and read the
    /// Snapshot once the whole history is folded, which the answer says.
    ///
    /// # Errors
    /// The refusal of a read or of the fold.
    pub(crate) fn step(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        budget: &mut ExportReadBudgetV1,
        may_continue: &mut dyn FnMut() -> bool,
    ) -> Result<bool, TimelineFoldErrorV1> {
        let mut read = 0;
        if self.fold.is_none() {
            read = self
                .read_inherited(host, budget)
                .map_err(TimelineFoldErrorV1::Read)?;
            if self.next <= self.fork_seq() {
                return Ok(false);
            }
            self.start(host).map_err(TimelineFoldErrorV1::Fold)?;
        }
        self.fold_share(EXPORT_STEP_EVENTS.saturating_sub(read), may_continue)
            .map_err(TimelineFoldErrorV1::Fold)
    }

    /// Fold at most `room` Events and, with the last of them, read the
    /// Snapshot, so no inventory change comes between the two.
    fn fold_share(
        &mut self,
        room: usize,
        may_continue: &mut dyn FnMut() -> bool,
    ) -> Result<bool, ExportTimelineResultErrorV1> {
        let history = self.history.as_slice();
        let ancestry = &self.ancestry;
        let projections = &mut self.reducers.projections;
        let folded = self.fold.as_mut().map_or(Ok(false), |fold| {
            fold.fold(projections, ancestry, history, room, may_continue)
        })?;
        if let Some(fold) = self.fold.take_if(|_| folded) {
            let snapshot = fold.snapshot(projections, &self.ancestry, may_continue)?;
            self.snapshot = Some(Box::new(snapshot));
        }
        Ok(folded)
    }

    fn fork_seq(&self) -> u64 {
        self.meta
            .fork_point
            .map_or(0, |(_, fork_seq)| fork_seq.as_u64())
    }

    /// Read inherited Events until the step's share is used or none is left,
    /// and answer how many were read.
    fn read_inherited(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        budget: &mut ExportReadBudgetV1,
    ) -> Result<usize, ExportReadErrorV1> {
        // A root inherits none.
        if self.fork_seq() == 0 {
            return Ok(0);
        }
        let before = budget.remaining_read_bytes;
        let mut read = 0;
        while read < EXPORT_STEP_EVENTS
            && before - budget.remaining_read_bytes
                < u64::try_from(EXPORT_READ_CALL_BYTES_V1).unwrap_or(u64::MAX)
        {
            let page = host
                .read_sender()
                .map_err(ExportReadErrorV1::Host)
                .and_then(|mut reads| {
                    reads.read_export_inherited_history(&self.meta, self.next, budget)
                })?;
            // Only the call past the Fork point answers no Event.
            if page.is_empty() {
                break;
            }
            read += page.len();
            self.next += u64::try_from(page.len()).unwrap_or(u64::MAX);
            self.history.append(OpenedEventsV1::new(page));
        }
        Ok(read)
    }

    /// Join the inherited and own Events and start the result.
    fn start(&mut self, host: &ErasureExecutionHostV1) -> Result<(), ExportTimelineResultErrorV1> {
        let history = export_logical_history_v1(&self.meta, self.history.take(), self.own.take());
        self.history = OpenedEventsV1::new(history);
        self.reducers
            .projections
            .bind_erasure_gate(host.containment_gate());
        ExportTimelineFoldV1::new(self.meta.id, self.history.as_slice())
            .map(|fold| self.fold = Some(Box::new(fold)))
    }

    /// The history read so far, with the refusal of its fold.
    pub(crate) fn refuse(self, error: ExportTimelineResultErrorV1) -> FoldedTimelineV1 {
        let Self {
            meta,
            ancestry,
            history,
            ..
        } = self;
        FoldedTimelineV1 {
            meta,
            ancestry,
            history,
            result: Err(error),
        }
    }

    /// The result of the folded history. It reads nothing from the store.
    pub(crate) fn finish(self, mut may_continue: impl FnMut() -> bool) -> FoldedTimelineV1 {
        let Self {
            meta,
            ancestry,
            history,
            snapshot,
            ..
        } = self;
        let result = snapshot
            .ok_or(ExportTimelineResultErrorV1::Unavailable)
            .and_then(|snapshot| snapshot.result(history.as_slice(), &mut may_continue));
        FoldedTimelineV1 {
            meta,
            ancestry,
            history,
            result,
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::time::Duration;

    use pos_core::{EntityId, Event};

    use super::super::{
        replay::world_reducers,
        tests::{append_export_event, export_host, export_ok, MustV1},
    };
    use super::*;

    /// The first step of the fold of an owned root whose own Events are two of
    /// its Events as `arranged` answers them.
    fn first_step(
        arranged: impl FnOnce(&mut Vec<Event>),
        mut may_continue: impl FnMut() -> bool,
    ) -> Result<bool, TimelineFoldErrorV1> {
        let mut host = export_host();
        let actor = EntityId::new();
        let root = host
            .command_sender()
            .must()
            .create_owned_timeline("t", actor)
            .must();
        let mut events: Vec<Event> = [0_u8, 1]
            .map(|byte| append_export_event(&mut host, root.meta.id, actor, "note", vec![byte]))
            .into();
        arranged(&mut events);
        let reducers = export_ok(world_reducers()).must();
        let fold = TimelineFoldV1::new(vec![root.meta], OpenedEventsV1::new(events), reducers);
        let mut budget = ExportReadBudgetV1 {
            deadline: Instant::now() + Duration::from_mins(1),
            remaining_read_bytes: 0,
        };
        let mut fold = export_ok(fold).must();
        fold.step(&mut host, &mut budget, &mut may_continue)
    }

    #[test]
    fn a_step_folds_a_root_without_reading() {
        let stepped = first_step(|_| {}, || true);
        assert!(matches!(stepped, Ok(true)), "{stepped:?}");
    }

    #[test]
    fn a_step_answers_a_history_out_of_timeline_order() {
        let stepped = first_step(|events| events.swap(0, 1), || true);
        assert!(
            matches!(
                stepped,
                Err(TimelineFoldErrorV1::Fold(
                    ExportTimelineResultErrorV1::NonCanonicalOrder
                ))
            ),
            "{stepped:?}"
        );
    }

    #[test]
    fn a_step_answers_a_stop_of_the_host() {
        let stepped = first_step(|_| {}, || false);
        assert!(
            matches!(
                stepped,
                Err(TimelineFoldErrorV1::Fold(
                    ExportTimelineResultErrorV1::Stopped
                ))
            ),
            "{stepped:?}"
        );
    }
}
