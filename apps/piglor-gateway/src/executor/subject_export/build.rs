//! The member work of one build, in steps.
//!
//! Each step reads at most its share of Events and revisions and returns, so
//! that the store worker serves other commands between two steps. Every step
//! reads what the pin step named; a pinned row that stops being readable ends
//! the build.
//!
//! A build that makes a claim splits each Timeline into parts and ends the
//! volume at its bounds; a read builds the parts the claim pinned.

use std::{
    collections::BTreeSet,
    num::NonZeroU64,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Instant,
};

use zeroize::{Zeroize, Zeroizing};

use pos_core::{
    store::zeroize_event_plaintext_staging, CoreError, EntityId, ErasureHostErrorV1, Event,
    GatewayRevisionKeyV1, GatewayRevisionPortV1, TimelineId, TimelineMeta,
};
use pos_runtime::{
    export_ensemble_row_len_v1, export_ensemble_rows_from_v1, export_event_read_cost_v1,
    export_event_row_len_v1, export_event_rows_from_v1, export_member_digest_v1,
    ErasureExecutionHostV1, ExportDataSourceV1, ExportEnsembleHeadV1, ExportEnsembleRowV1,
    ExportEventRowV1, ExportEventsHeadV1, ExportForkPointV1, ExportManifestRowV1,
    ExportMemberContentV1, ExportMemberWriterV1, ExportPositionV1, ExportReadBudgetV1,
    ExportReadErrorV1, ExportRevisionMemberV1, OpenedDataHoldV1, SubjectExportMemberFactV1,
};

#[cfg(target_os = "linux")]
use super::ExportMemberReadBackV1;
use super::{
    built_revision_member, charge_export_member, export_budget, export_build_failure,
    export_deadline_check, export_disclosed_record, export_readable_fact, export_revision_cost,
    load_export_revision,
    pins::{ExportPinsV1, ExportRowIdV1, ExportRowStateV1, ExportRowV1},
    read_revisions, subject_export_bound, subject_export_read_error, unread_export_member,
    volume::{export_epoch_fit, export_part_position, ExportAddedV1, ExportVolumeV1},
    BuildResult, BuiltExportMemberV1, ExportBuildErrorV1, ExportLimitsV1, ExportResult,
};
use crate::subject_export::SubjectExportFailureV1;

/// The Events after which a step ends.
pub(super) const EXPORT_STEP_EVENTS: usize = 2_048;
/// The read bytes after which a step ends.
const EXPORT_STEP_BYTES: u64 = 2 * 1024 * 1024;
/// The read calls after which a step ends, however little each reads.
const EXPORT_STEP_CALLS: usize = 256;

/// One item of a build, in member order: a Timeline, or one pinned part of
/// it, or a revision.
#[derive(Clone, Copy, Debug)]
pub(super) enum ExportItemV1 {
    Timeline {
        id: TimelineId,
        /// The local sequence of its first row.
        first: u64,
        local_head: u64,
        /// The last row of a pinned part; `None` for a Timeline that is still
        /// to be split.
        last: Option<u64>,
        ensemble: bool,
        /// Whether the member was available at creation; one that was not is
        /// never read.
        available: bool,
    },
    Revision {
        key: GatewayRevisionKeyV1,
        available: bool,
    },
}

/// What a build keeps of the content it reads, besides the digests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExportKeepV1 {
    Nothing,
    /// The own Events of every `events` member, which the creation fold
    /// reads.
    FoldEvents,
    /// The own Events of one `events` member, which its Replay folds.
    #[cfg(target_os = "linux")]
    TimelineEvents(TimelineId),
    /// The bytes of the members, for the one member that is asked for.
    Bytes,
}

impl ExportKeepV1 {
    fn keeps_events(self, timeline: TimelineId) -> bool {
        match self {
            Self::FoldEvents => true,
            #[cfg(target_os = "linux")]
            Self::TimelineEvents(kept) => kept == timeline,
            Self::Nothing | Self::Bytes => false,
        }
    }
}

/// Opened Events, to wipe together.
#[derive(Default)]
struct HeldEventsV1 {
    events: Vec<Event>,
}

impl Zeroize for HeldEventsV1 {
    /// Wipe every payload that no other copy shares.
    fn zeroize(&mut self) {
        for event in &mut self.events {
            // A shared payload stays: its other holder still reads it.
            let _scrubbed = zeroize_event_plaintext_staging(std::slice::from_mut(event));
        }
    }
}

/// Events a build holds opened, wiped when they are dropped.
#[derive(Debug, Default)]
pub(crate) struct OpenedEventsV1(Zeroizing<HeldEventsV1>);

impl OpenedEventsV1 {
    pub(crate) fn new(events: Vec<Event>) -> Self {
        Self(Zeroizing::new(HeldEventsV1 { events }))
    }

    pub(crate) fn as_slice(&self) -> &[Event] {
        &self.0.events
    }

    pub(crate) fn append(&mut self, mut more: Self) {
        self.0.events.append(&mut more.0.events);
    }

    /// Take the first `count` Events.
    fn split_front(&mut self, count: usize) -> Self {
        let count = count.min(self.0.events.len());
        Self::new(self.0.events.drain(..count).collect())
    }

    /// The Events, for a caller that holds them opened in turn.
    pub(crate) fn take(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.0.events)
    }
}

/// What one step has read so far.
#[derive(Default)]
struct ExportStepShareV1 {
    events: usize,
    bytes: u64,
    calls: usize,
}

impl ExportStepShareV1 {
    const fn has_room(&self) -> bool {
        self.events < EXPORT_STEP_EVENTS
            && self.bytes < EXPORT_STEP_BYTES
            && self.calls < EXPORT_STEP_CALLS
    }

    /// Count one read call.
    const fn add(&mut self, events: usize, bytes: u64) {
        self.events = self.events.saturating_add(events);
        self.bytes = self.bytes.saturating_add(bytes);
        self.calls = self.calls.saturating_add(1);
    }
}

/// The rows of the Events of one read call.
enum ExportRowsV1 {
    Events(Vec<ExportEventRowV1>),
    Ensemble(Vec<ExportEnsembleRowV1>),
}

impl ExportRowsV1 {
    /// The encoded length of row `index` at local sequence `position`.
    fn row_len(&self, index: usize, position: u64) -> usize {
        match self {
            Self::Events(rows) => rows
                .get(index)
                .map_or(0, |row| export_event_row_len_v1(position, row)),
            Self::Ensemble(rows) => rows
                .get(index)
                .map_or(0, |row| export_ensemble_row_len_v1(position, row)),
        }
    }

    /// Write `count` rows from `start`.
    fn push(&self, writer: &mut ExportMemberWriterV1, (start, count): (usize, usize)) {
        match self {
            Self::Events(rows) => {
                writer.push_event_rows(rows.get(start..start + count).unwrap_or_default());
            }
            Self::Ensemble(rows) => {
                writer.push_ensemble_rows(rows.get(start..start + count).unwrap_or_default());
            }
        }
    }
}

/// Which bound stops a part before a row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExportStopV1 {
    Part,
    Volume,
}

/// The fields of an [`ExportItemV1::Timeline`].
#[derive(Clone, Copy)]
struct ExportTimelineStartV1 {
    id: TimelineId,
    first: u64,
    local_head: u64,
    last: Option<u64>,
    ensemble: bool,
    available: bool,
}

/// The Timeline a build is writing.
struct ExportTimelineWorkV1 {
    meta: TimelineMeta,
    /// The first local sequence of its item.
    first: u64,
    local_head: u64,
    /// The last local sequence to read.
    end: u64,
    ensemble: bool,
    /// The local sequence of the next Event to read.
    next: u64,
    /// The first local sequence of the part being written, and the bytes its
    /// rows were read from.
    part_first: u64,
    part_read: u64,
    writer: ExportMemberWriterV1,
    own: OpenedEventsV1,
}

/// What the pin step of one build decided.
pub(super) struct ExportPlanV1 {
    pub(super) limits: ExportLimitsV1,
    pub(super) actor: EntityId,
    /// The instant the pin step began, which the deadline counts from.
    pub(super) started: Instant,
    pub(super) keep: ExportKeepV1,
    pub(super) pins: ExportPinsV1,
    pub(super) items: Vec<ExportItemV1>,
    /// Whether the build makes a claim: it splits Timelines into parts, ends
    /// the volume at its bounds and records the epochs read.
    pub(super) admits: bool,
}

/// One build between its pin step and its final step.
pub(crate) struct ExportBuildV1 {
    limits: ExportLimitsV1,
    actor: EntityId,
    budget: ExportReadBudgetV1,
    stop: Arc<AtomicBool>,
    keep: ExportKeepV1,
    pins: Arc<ExportPinsV1>,
    holds: Vec<OpenedDataHoldV1>,
    items: Vec<ExportItemV1>,
    /// The item being built.
    at: usize,
    current: Option<Box<ExportTimelineWorkV1>>,
    members: Vec<BuiltExportMemberV1>,
    total: usize,
    volume: Option<ExportVolumeV1>,
}

/// The read totals and deadline of the build of `plan`.
fn export_plan_budget(plan: &ExportPlanV1) -> ExportReadBudgetV1 {
    let mut budget = export_budget(&plan.limits, plan.started);
    if plan.admits {
        // A volume counts the rows it keeps itself.
        budget.remaining_read_bytes = u64::MAX;
    }
    budget
}

/// Why an item's Timeline is listed without being read, if it is.
fn export_unread_fact(row: &ExportRowV1, available: bool) -> Option<SubjectExportMemberFactV1> {
    match row.state {
        ExportRowStateV1::Hidden => Some(SubjectExportMemberFactV1::TimelineHidden),
        _ => (!available || !row.readable()).then_some(SubjectExportMemberFactV1::TimelineFrozen),
    }
}

/// The retryable answer of a build whose pinned rows changed.
pub(super) const fn export_changed() -> SubjectExportFailureV1 {
    SubjectExportFailureV1::Store(CoreError::ErasureContainmentUnavailable)
}

/// Refuse once a key step asked the holder of `stop` to stop.
pub(super) fn require_unstopped(stop: &AtomicBool) -> ExportResult<()> {
    (!stop.load(Ordering::SeqCst))
        .then_some(())
        .ok_or_else(export_changed)
}

impl ExportBuildV1 {
    /// Start the build of `plan`, holding what it may open.
    pub(super) fn new(host: &ErasureExecutionHostV1, plan: ExportPlanV1) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let holds = plan.pins.holds(host, &stop);
        let budget = export_plan_budget(&plan);
        Self {
            budget,
            limits: plan.limits,
            actor: plan.actor,
            stop,
            keep: plan.keep,
            pins: Arc::new(plan.pins),
            holds,
            items: plan.items,
            at: 0,
            current: None,
            members: Vec::new(),
            total: 0,
            volume: plan.admits.then(ExportVolumeV1::default),
        }
    }

    /// Do one command's share of the member work, and answer whether every
    /// member is built.
    ///
    /// # Errors
    /// The retryable store failure once a pinned row changed or a key step
    /// asked the build to stop, and else the refusal of the build.
    pub(crate) fn step(&mut self, host: &mut ErasureExecutionHostV1) -> ExportResult<bool> {
        require_unstopped(&self.stop)?;
        match self.work_share(host) {
            Ok(done) => Ok(done),
            Err(error) => Err(self.step_refusal(host, error)?),
        }
    }

    /// Refuse once a pinned row no longer answers as it did at the pin.
    ///
    /// # Errors
    /// The retryable store failure, and the failures of the row check.
    pub(crate) fn require_unchanged(&self, host: &mut ErasureExecutionHostV1) -> ExportResult<()> {
        require_unstopped(&self.stop)?;
        self.pins
            .unchanged(host)?
            .then_some(())
            .ok_or_else(export_changed)
    }

    /// What a refused step answers. A refusal that comes from content is
    /// answered only for rows that did not change.
    fn step_refusal(
        &self,
        host: &mut ErasureExecutionHostV1,
        error: ExportBuildErrorV1,
    ) -> ExportResult<SubjectExportFailureV1> {
        match error {
            ExportBuildErrorV1::Changed
            | ExportBuildErrorV1::Host(ErasureHostErrorV1::AccessFrozen) => Ok(export_changed()),
            ExportBuildErrorV1::DeadlineExceeded
            | ExportBuildErrorV1::Consent(_)
            | ExportBuildErrorV1::Binding(_) => Ok(export_build_failure(error, &self.limits)),
            _ => self
                .require_unchanged(host)
                .map(|()| export_build_failure(error, &self.limits)),
        }
    }

    /// Whether every item of the volume is built.
    fn is_done(&self) -> bool {
        self.at >= self.items.len() || self.volume.as_ref().is_some_and(|volume| volume.full)
    }

    fn work_share(&mut self, host: &mut ErasureExecutionHostV1) -> BuildResult<bool> {
        export_deadline_check(self.budget.deadline, Instant::now())?;
        let mut share = ExportStepShareV1::default();
        while share.has_room() {
            let Some(&item) = self.items.get(self.at).filter(|_| !self.is_done()) else {
                break;
            };
            self.work_next(host, &mut share, item)?;
        }
        if !self.is_done() {
            return Ok(false);
        }
        self.drop_untaken(host);
        Ok(true)
    }

    /// Drop the items the volume did not take, with their pins and holds.
    fn drop_untaken(&mut self, host: &ErasureExecutionHostV1) {
        if self.at >= self.items.len() {
            return;
        }
        self.items.truncate(self.at);
        let taken: BTreeSet<ExportRowIdV1> = self
            .items
            .iter()
            .map(|item| match *item {
                ExportItemV1::Timeline { id, .. } => ExportRowIdV1::Timeline(id),
                ExportItemV1::Revision { key, .. } => ExportRowIdV1::Revision(key),
            })
            .collect();
        // Nothing shares the pins before the volume is built.
        if let Some(pins) = Arc::get_mut(&mut self.pins) {
            pins.retain_taken(&taken);
        }
        self.holds = self.pins.holds(host, &self.stop);
    }

    /// One read call of `item`, the next member, or the revisions that follow
    /// one another from it.
    fn work_next(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        share: &mut ExportStepShareV1,
        item: ExportItemV1,
    ) -> BuildResult<()> {
        if let Some(work) = self.current.take() {
            return self.timeline_call(host, share, work);
        }
        match item {
            ExportItemV1::Timeline {
                id,
                first,
                local_head,
                last,
                ensemble,
                available,
            } => {
                let start = ExportTimelineStartV1 {
                    id,
                    first,
                    local_head,
                    last,
                    ensemble,
                    available,
                };
                self.start_timeline(host, share, start)
            }
            ExportItemV1::Revision { .. } => self.revision_run(host, share),
        }
    }

    /// Start one Timeline item; one that may not be read has no bytes and is
    /// never read.
    fn start_timeline(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        share: &mut ExportStepShareV1,
        start: ExportTimelineStartV1,
    ) -> BuildResult<()> {
        let ExportTimelineStartV1 {
            id,
            first,
            local_head,
            last,
            ensemble,
            available,
        } = start;
        if let Some(volume) = self.volume.as_mut() {
            volume.mark_timeline(self.members.len(), self.total);
            if self.members.len() >= self.limits.data_members {
                volume.end(export_part_position(id, (first, local_head), ensemble));
                return Ok(());
            }
        }
        let row = self
            .pins
            .row(ExportRowIdV1::Timeline(id))
            .ok_or(ExportBuildErrorV1::Internal)?;
        if let Some(fact) = export_unread_fact(row, available) {
            let source = export_timeline_source(id, first, ensemble);
            self.push_member(unread_export_member(source, fact))?;
            self.at += 1;
            return Ok(());
        }
        let meta = row.meta.clone().ok_or(ExportBuildErrorV1::Internal)?;
        let end = last.unwrap_or(local_head);
        let rows = last.map(|last| last.saturating_add(1).saturating_sub(first));
        let writer = self.new_writer(&meta, (ensemble, local_head), (first, rows));
        let work = ExportTimelineWorkV1 {
            meta,
            first,
            local_head,
            end,
            ensemble,
            next: first,
            part_first: first,
            part_read: 0,
            writer,
            own: OpenedEventsV1::default(),
        };
        self.timeline_call(host, share, Box::new(work))
    }

    /// The writer of the part of `meta` that starts at `first`.
    fn new_writer(
        &self,
        meta: &TimelineMeta,
        (ensemble, local_head): (bool, u64),
        (first, rows): (u64, Option<u64>),
    ) -> ExportMemberWriterV1 {
        let keep_bytes = self.keep == ExportKeepV1::Bytes;
        if ensemble {
            let head = ExportEnsembleHeadV1 {
                timeline_id: meta.id,
                local_head,
                first_local_seq: first,
            };
            return ExportMemberWriterV1::ensemble(head, self.actor, rows, keep_bytes);
        }
        let head = ExportEventsHeadV1 {
            timeline_id: meta.id,
            actor_owned: meta.owner == Some(self.actor),
            fork: meta.fork_point.map(|(parent, fork_seq)| ExportForkPointV1 {
                parent,
                fork_seq: fork_seq.as_u64(),
            }),
            local_head,
            first_local_seq: first,
        };
        ExportMemberWriterV1::events(head, self.actor, rows, keep_bytes)
    }

    /// Read one call of the Timeline being written, and write its rows.
    fn timeline_call(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        share: &mut ExportStepShareV1,
        mut work: Box<ExportTimelineWorkV1>,
    ) -> BuildResult<()> {
        let first = work.next;
        let before = self.budget.remaining_read_bytes;
        let read = host
            .read_sender()
            .map_err(ExportReadErrorV1::Host)
            .and_then(|mut reads| {
                reads.read_export_timeline_member(&work.meta, first, work.end, &mut self.budget)
            })
            .map_err(subject_export_read_error)?;
        let events = OpenedEventsV1::new(read);
        share.add(
            events.as_slice().len(),
            before - self.budget.remaining_read_bytes,
        );
        let rows = self.rows_of(&work, events.as_slice())?;
        if self.write_call(host, &mut work, (rows, events))? {
            return self.end_in_timeline(*work);
        }
        export_deadline_check(self.budget.deadline, Instant::now())?;
        if work.next > work.end {
            self.finish_timeline(*work)
        } else {
            // A call that wrote no row would be made again for ever.
            (work.next != first)
                .then_some(())
                .ok_or(ExportBuildErrorV1::Internal)
                .map(|()| self.current = Some(work))
        }
    }

    fn rows_of(&self, work: &ExportTimelineWorkV1, events: &[Event]) -> BuildResult<ExportRowsV1> {
        if work.ensemble {
            export_ensemble_rows_from_v1(events, work.next, &export_disclosed_record)
                .map(ExportRowsV1::Ensemble)
        } else {
            export_event_rows_from_v1(events, work.next, self.actor).map(ExportRowsV1::Events)
        }
        .ok()
        .ok_or(ExportBuildErrorV1::Internal)
    }

    /// Write the rows of one read call, ending parts at their bounds; `true`
    /// once a bound of the volume stops before one of them.
    fn write_call(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        work: &mut ExportTimelineWorkV1,
        (rows, mut events): (ExportRowsV1, OpenedEventsV1),
    ) -> BuildResult<bool> {
        let costs: Vec<u64> = events
            .as_slice()
            .iter()
            .map(export_event_read_cost_v1)
            .collect();
        let mut start = 0;
        // A turn takes a row or starts the next part, so a call has at most
        // one turn more than it has rows.
        for _ in 0..=costs.len() {
            let Some(rest @ [_, ..]) = costs.get(start..) else {
                break;
            };
            let (fit, stop) = self.fit_rows(work, &rows, (start, rest));
            let (taken, stop) = self.fit_epochs(host, work, (fit, stop))?;
            rows.push(&mut work.writer, (start, taken));
            let cost = rest
                .iter()
                .take(taken)
                .fold(0, |sum: u64, cost| sum.saturating_add(*cost));
            work.part_read = work.part_read.saturating_add(cost);
            if let Some(volume) = self.volume.as_mut() {
                volume.read = volume.read.saturating_add(cost);
            }
            work.next = work.next.saturating_add(subject_export_bound(taken));
            let kept = events.split_front(taken);
            if !work.ensemble && self.keep.keeps_events(work.meta.id) {
                work.own.append(kept);
            }
            start += taken;
            match stop {
                Some(ExportStopV1::Volume) => return Ok(true),
                Some(ExportStopV1::Part) => {
                    // A row that fits no empty part fits no later one.
                    if work.next == work.part_first {
                        return Err(ExportBuildErrorV1::Internal);
                    }
                    self.next_part(work)?;
                    if self.members.len() >= self.limits.data_members {
                        return Ok(true);
                    }
                }
                None => {}
            }
        }
        Ok(false)
    }

    /// How many of the rows from `start` fit the part and the volume, and the
    /// bound that stops before the next one.
    fn fit_rows(
        &self,
        work: &ExportTimelineWorkV1,
        rows: &ExportRowsV1,
        (start, costs): (usize, &[u64]),
    ) -> (usize, Option<ExportStopV1>) {
        let Some(volume) = self.volume.as_ref() else {
            return (costs.len(), None);
        };
        let (mut bytes, mut read) = (0_usize, 0_u64);
        for (index, cost) in costs.iter().enumerate() {
            let position = work.next.saturating_add(subject_export_bound(index));
            bytes = bytes.saturating_add(rows.row_len(start + index, position));
            read = read.saturating_add(*cost);
            let size = work
                .writer
                .size_with(subject_export_bound(index + 1), bytes);
            if self.total.saturating_add(size) > self.limits.bytes
                || volume.read.saturating_add(read) > self.limits.read_bytes
            {
                return (index, Some(ExportStopV1::Volume));
            }
            if size > self.limits.part_bytes
                || work.part_read.saturating_add(read) > self.limits.part_read_bytes
            {
                return (index, Some(ExportStopV1::Part));
            }
        }
        (costs.len(), None)
    }

    /// Cut `fit` rows before the first that would add one epoch too many.
    fn fit_epochs(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        work: &ExportTimelineWorkV1,
        (fit, stop): (usize, Option<ExportStopV1>),
    ) -> BuildResult<(usize, Option<ExportStopV1>)> {
        let maximum = self.limits.mode_profiles;
        let Some(volume) = self.volume.as_mut() else {
            return Ok((fit, stop));
        };
        let kept = export_epoch_fit(
            host.gateway_mode_binding(),
            work.meta.id,
            (work.next, subject_export_bound(fit)),
            (&mut volume.epochs, maximum),
        )?;
        let kept = usize::try_from(kept).unwrap_or(fit);
        Ok(if kept < fit {
            (kept, Some(ExportStopV1::Volume))
        } else {
            (fit, stop)
        })
    }

    /// Add the part being written, and start the next one at the next row.
    fn next_part(&mut self, work: &mut ExportTimelineWorkV1) -> BuildResult<()> {
        let writer = self.new_writer(
            &work.meta,
            (work.ensemble, work.local_head),
            (work.next, None),
        );
        let written = std::mem::replace(&mut work.writer, writer);
        let part = (work.part_first, std::mem::take(&mut work.own));
        work.part_first = work.next;
        work.part_read = 0;
        self.push_part(&work.meta, work.ensemble, written, part)
    }

    /// Add one written part to the volume.
    fn push_part(
        &mut self,
        meta: &TimelineMeta,
        ensemble: bool,
        writer: ExportMemberWriterV1,
        (first, own): (u64, OpenedEventsV1),
    ) -> BuildResult<()> {
        let written = writer.finish().ok().ok_or(ExportBuildErrorV1::Internal)?;
        let digest = written.digest.unwrap_or_default();
        let member = BuiltExportMemberV1 {
            row: ExportManifestRowV1 {
                source: export_timeline_source(meta.id, first, ensemble),
                fact: export_readable_fact(written.withheld),
                content: Some(ExportMemberContentV1 {
                    digest,
                    byte_size: written.byte_size,
                }),
            },
            bytes: written.bytes,
            unhashed: written.digest.is_none(),
            epoch: None,
            #[cfg(target_os = "linux")]
            read: Some(ExportMemberReadBackV1 {
                meta: meta.clone(),
                events: own,
            }),
        };
        #[cfg(not(target_os = "linux"))]
        drop(own);
        self.push_member(member)
    }

    /// The last part of a Timeline whose rows are all written. A part without
    /// rows, of an empty Timeline, may still not fit the volume.
    fn finish_timeline(&mut self, work: ExportTimelineWorkV1) -> BuildResult<()> {
        if self.part_passes_volume(&work.writer) {
            return self.end_in_timeline(work);
        }
        let ExportTimelineWorkV1 {
            meta,
            ensemble,
            writer,
            part_first,
            own,
            ..
        } = work;
        self.push_part(&meta, ensemble, writer, (part_first, own))?;
        self.at += 1;
        Ok(())
    }

    /// Whether the part of `writer` passes what the volume may still hold.
    fn part_passes_volume(&self, writer: &ExportMemberWriterV1) -> bool {
        let size = writer.size_with(0, 0);
        self.volume.is_some() && self.total.saturating_add(size) > self.limits.bytes
    }

    /// End the volume at a bound met inside a Timeline: between two of its
    /// parts when it is the first item, and else before it, dropping what was
    /// built of it.
    fn end_in_timeline(&mut self, work: ExportTimelineWorkV1) -> BuildResult<()> {
        let mark = self.volume.as_ref().map_or(0, |volume| volume.mark.members);
        let first_item = mark == 0;
        let from = if first_item { work.next } else { work.first };
        let next = export_part_position(work.meta.id, (from, work.local_head), work.ensemble);
        if first_item {
            self.keep_first_item(work)?;
        } else {
            self.drop_timeline(mark);
        }
        self.end_volume(next)
    }

    /// Keep the parts of a first item that the volume takes, and at least one.
    fn keep_first_item(&mut self, work: ExportTimelineWorkV1) -> BuildResult<()> {
        if work.writer.rows() > 0 {
            let ExportTimelineWorkV1 {
                meta,
                ensemble,
                writer,
                part_first,
                own,
                ..
            } = work;
            self.push_part(&meta, ensemble, writer, (part_first, own))?;
        }
        if self.members.is_empty() {
            return Err(ExportBuildErrorV1::Internal);
        }
        self.at += 1;
        Ok(())
    }

    /// Restore the volume to what it held before the Timeline being built.
    fn drop_timeline(&mut self, members: usize) {
        self.members.truncate(members);
        self.volume.iter_mut().for_each(|volume| {
            self.total = volume.mark.total;
            volume.restore_mark();
        });
    }

    fn end_volume(&mut self, next: ExportPositionV1) -> BuildResult<()> {
        self.volume
            .as_mut()
            .map(|volume| volume.end(next))
            .ok_or(ExportBuildErrorV1::Internal)
    }

    /// Charge `member` to the running total and add it.
    fn push_member(&mut self, member: BuiltExportMemberV1) -> BuildResult<()> {
        charge_export_member(&mut self.total, member, &self.budget)
            .map(|member| self.members.push(member))
    }

    /// Hash the parts whose writer could not, off the store worker.
    pub(crate) fn hash_parts(&mut self) {
        // Only a build that splits leaves a part unhashed, and it keeps no bytes.
        for member in self.members.iter_mut().filter(|member| member.unhashed) {
            member
                .bytes
                .take()
                .zip(member.row.content.as_mut())
                .into_iter()
                .for_each(|(bytes, content)| content.digest = export_member_digest_v1(&bytes));
            member.unhashed = false;
        }
    }

    /// Build the revisions that follow one another, on one port, so that
    /// their person key is looked up once.
    fn revision_run(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        share: &mut ExportStepShareV1,
    ) -> BuildResult<()> {
        let calls = share.calls;
        read_revisions(host, |port| {
            while share.has_room() && !self.is_done() {
                let Some(&ExportItemV1::Revision { key, available }) = self.items.get(self.at)
                else {
                    break;
                };
                self.revision_member(port, share, (key, available))?;
            }
            // A run that read nothing would be started again for ever.
            (share.calls != calls)
                .then_some(())
                .ok_or(ExportBuildErrorV1::Internal)
        })
    }

    /// One revision, opened and dropped here unless its bytes are asked for.
    fn revision_member(
        &mut self,
        port: &dyn GatewayRevisionPortV1,
        share: &mut ExportStepShareV1,
        (key, available): (GatewayRevisionKeyV1, bool),
    ) -> BuildResult<()> {
        let readable = available
            && self
                .pins
                .row(ExportRowIdV1::Revision(key))
                .ok_or(ExportBuildErrorV1::Internal)?
                .readable();
        let revision = self.open_counted_revision(port, share, (key, readable))?;
        let member = built_revision_member(self.actor, &revision)?;
        self.add_revision(key, member, export_revision_cost(&revision))
    }

    /// Open one revision as a read call of `share`; one pinned readable must
    /// still be present.
    fn open_counted_revision(
        &mut self,
        port: &dyn GatewayRevisionPortV1,
        share: &mut ExportStepShareV1,
        (key, readable): (GatewayRevisionKeyV1, bool),
    ) -> BuildResult<ExportRevisionMemberV1> {
        let before = self.budget.remaining_read_bytes;
        let revision = open_revision(port, self.actor, (key, readable), &mut self.budget)?;
        share.add(1, before - self.budget.remaining_read_bytes);
        if readable {
            require_present(&revision)?;
        }
        Ok(revision)
    }

    /// Add the revision `member` to the volume, when the volume takes it.
    fn add_revision(
        &mut self,
        key: GatewayRevisionKeyV1,
        member: BuiltExportMemberV1,
        cost: u64,
    ) -> BuildResult<()> {
        if self.take_revision(key, &member, cost)? {
            let member = self.without_unasked_bytes(member);
            self.push_member(member)?;
            self.at += 1;
        }
        Ok(())
    }

    /// Whether the volume takes the revision `member`; one it does not take
    /// ends it.
    fn take_revision(
        &mut self,
        key: GatewayRevisionKeyV1,
        member: &BuiltExportMemberV1,
        cost: u64,
    ) -> BuildResult<bool> {
        let size = member.row.content.map_or(0, |content| content.byte_size);
        let added = ExportAddedV1 {
            members: self.members.len() + 1,
            total: self
                .total
                .saturating_add(usize::try_from(size).unwrap_or(usize::MAX)),
            cost,
            epoch: member.epoch,
        };
        let Some(volume) = self.volume.as_mut() else {
            return Ok(true);
        };
        if volume.admits(added, &self.limits) {
            volume.read = volume.read.saturating_add(cost);
            volume.epochs.extend(member.epoch);
            return Ok(true);
        }
        if self.members.is_empty() {
            return Err(ExportBuildErrorV1::Internal);
        }
        volume.end(ExportPositionV1::Revision(key));
        Ok(false)
    }

    /// `member` without its bytes, unless they are asked for.
    fn without_unasked_bytes(&self, mut member: BuiltExportMemberV1) -> BuiltExportMemberV1 {
        if self.keep != ExportKeepV1::Bytes {
            member.bytes = None;
        }
        member
    }

    /// The pinned chain of `timeline`, or `None` when a Timeline of it was
    /// not readable at the pin.
    #[cfg(target_os = "linux")]
    pub(crate) fn ancestry(&self, timeline: TimelineId) -> Option<Vec<TimelineMeta>> {
        self.pins.ancestry(timeline)
    }

    /// The own Events kept for `timeline`, taken from its parts in order.
    #[cfg(target_os = "linux")]
    pub(crate) fn take_own_events(&mut self, timeline: TimelineId) -> OpenedEventsV1 {
        self.members
            .iter_mut()
            .filter_map(|member| member.read.as_mut())
            .filter(|read| read.meta.id == timeline)
            .fold(OpenedEventsV1::default(), |mut events, read| {
                events.append(std::mem::take(&mut read.events));
                events
            })
    }

    /// Refuse once a key step asked the build to stop.
    ///
    /// # Errors
    /// The retryable store failure.
    #[cfg(target_os = "linux")]
    pub(crate) fn require_unstopped(&self) -> ExportResult<()> {
        require_unstopped(&self.stop)
    }

    pub(super) const fn actor(&self) -> EntityId {
        self.actor
    }

    pub(super) const fn limits(&self) -> ExportLimitsV1 {
        self.limits
    }

    pub(crate) const fn deadline(&self) -> Instant {
        self.budget.deadline
    }

    pub(super) const fn items(&self) -> &Vec<ExportItemV1> {
        &self.items
    }

    pub(super) fn pins(&self) -> Arc<ExportPinsV1> {
        Arc::clone(&self.pins)
    }

    pub(super) fn stop(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

    pub(super) const fn members(&self) -> &Vec<BuiltExportMemberV1> {
        &self.members
    }

    /// Change one pinned row to one the pin step found unreadable.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn freeze_pinned_row(&mut self, id: ExportRowIdV1) {
        if let Some(pins) = Arc::get_mut(&mut self.pins) {
            pins.freeze_for_test(id);
        }
    }

    /// Pass the build deadline now.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(super) fn expire_for_test(&mut self) {
        self.budget.deadline = Instant::now();
    }

    /// The members, for a caller that gives them back or ends the build.
    pub(super) fn take_members(&mut self) -> Vec<BuiltExportMemberV1> {
        std::mem::take(&mut self.members)
    }

    pub(super) fn restore_members(&mut self, members: Vec<BuiltExportMemberV1>) {
        self.members = members;
    }

    /// The distinct epochs of every exported commit, ascending.
    pub(super) fn produced_under_epochs(&self) -> Vec<NonZeroU64> {
        self.volume
            .iter()
            .flat_map(|volume| volume.epochs.iter().copied())
            .collect()
    }

    /// The first item the volume did not take, when a bound ended it.
    pub(super) fn next_position(&self) -> Option<ExportPositionV1> {
        self.volume.as_ref().and_then(|volume| volume.next)
    }
}

/// Open one revision when it is `readable`, and charge it against the build's
/// read total and deadline.
pub(super) fn open_revision(
    port: &dyn GatewayRevisionPortV1,
    actor: EntityId,
    (key, readable): (GatewayRevisionKeyV1, bool),
    budget: &mut ExportReadBudgetV1,
) -> BuildResult<ExportRevisionMemberV1> {
    let revision = if readable {
        load_export_revision(port, key)?
    } else {
        ExportRevisionMemberV1 {
            key,
            subject: actor,
            present: None,
        }
    };
    // Pinned content never grows, so passing the total is damage.
    budget.remaining_read_bytes = budget
        .remaining_read_bytes
        .checked_sub(export_revision_cost(&revision))
        .ok_or(ExportBuildErrorV1::Internal)?;
    export_deadline_check(budget.deadline, Instant::now()).map(|()| revision)
}

/// A revision pinned readable that reads as erased has changed.
fn require_present(member: &ExportRevisionMemberV1) -> BuildResult<()> {
    member
        .present
        .as_ref()
        .map(drop)
        .ok_or(ExportBuildErrorV1::Changed)
}

/// The source of the part of a Timeline that starts at `first`.
const fn export_timeline_source(
    timeline: TimelineId,
    first: u64,
    ensemble: bool,
) -> ExportDataSourceV1 {
    if ensemble {
        ExportDataSourceV1::Ensemble(timeline, first)
    } else {
        ExportDataSourceV1::Timeline(timeline, first)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::{CanonicalBytes, EventId, Hash, Kind, SchemaVersion, Seq, WallTime};

    use super::super::{
        pin_new_export,
        tests::{
            export_admission_of, export_host, export_ok, fresh_export_commit, owned_root, MustV1,
            EVENTS,
        },
        ExportPinV1,
    };
    use super::*;

    /// The build of a fresh request for one Event of an owned root.
    fn fresh_build(host: &mut ErasureExecutionHostV1) -> ExportBuildV1 {
        let actor = EntityId::new();
        owned_root(host, actor, 1);
        let commit = fresh_export_commit(actor, "k-1", EVENTS);
        let admission = export_admission_of(ExportLimitsV1::SERVED);
        let pinned = pin_new_export(host, &commit, &admission, Instant::now());
        let new = match export_ok(pinned).must() {
            ExportPinV1::Build(new) => Some(*new),
            ExportPinV1::Retried(_) => None,
        };
        new.ok_or("a fresh request builds").must().build
    }

    /// A change and a freeze that a step met are answered as a change, whatever
    /// the pinned rows answer now.
    #[test]
    fn a_change_or_a_freeze_met_by_a_step_is_answered_as_a_change() {
        let mut host = export_host();
        let build = fresh_build(&mut host);
        let frozen = ExportBuildErrorV1::Host(ErasureHostErrorV1::AccessFrozen);
        for error in [ExportBuildErrorV1::Changed, frozen] {
            let answer = export_ok(build.step_refusal(&mut host, error)).must();
            assert_eq!(
                format!("{answer:?}"),
                "Store(ErasureContainmentUnavailable)"
            );
        }
    }

    /// The wipe that runs when opened Events are dropped empties their payload
    /// and type, and leaves a payload another copy still reads.
    #[test]
    fn a_wipe_empties_every_payload_no_other_copy_reads() {
        let event = |payload: CanonicalBytes| Event {
            id: EventId::new(),
            entity: EntityId::new(),
            event_type: Kind::new("note"),
            payload,
            wall_time: WallTime::from_micros(0),
            seq: Seq::from_u64(1),
            causation_id: None,
            correlation_id: None,
            schema_version: SchemaVersion::V1,
            signature: None,
            signature_identity: None,
            origin: None,
            payload_hash: Hash::from_bytes([0; 32]),
        };
        let shared = CanonicalBytes::from_vec(vec![2, 3]);
        let mut held = HeldEventsV1 {
            events: vec![
                event(CanonicalBytes::from_vec(vec![1])),
                event(shared.clone()),
            ],
        };
        held.zeroize();
        let left: Vec<(&str, &[u8])> = held
            .events
            .iter()
            .map(|event| (event.event_type.as_str(), event.payload.as_slice()))
            .collect();
        let untouched: (&str, &[u8]) = ("note", &[2, 3]);
        assert_eq!(left, [("", &[][..]), untouched]);
        assert_eq!(shared.as_slice(), [2, 3]);
    }
}
