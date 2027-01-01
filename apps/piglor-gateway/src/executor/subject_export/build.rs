//! The member work of one build, in steps.
//!
//! Each step reads at most its share of Events and revisions and returns, so
//! that the store worker serves other commands between two steps. Every step
//! reads what the pin step named; a pinned row that stops being readable ends
//! the build.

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
    GatewayModeBindingPortV1, GatewayRevisionKeyV1, GatewayRevisionPortV1, Seq, TimelineId,
    TimelineMeta,
};
use pos_runtime::{
    export_ensemble_rows_from_v1, export_event_rows_from_v1, ErasureExecutionHostV1,
    ExportDataSourceV1, ExportEventsHeadV1, ExportForkPointV1, ExportManifestRowV1,
    ExportMemberContentV1, ExportMemberWriterV1, ExportReadBudgetV1, ExportReadErrorV1,
    ExportRevisionMemberV1, OpenedDataHoldV1, MAX_EXPORT_MEMBER_BYTES_V1,
};

#[cfg(target_os = "linux")]
use super::ExportMemberReadBackV1;
use super::{
    built_revision_member, charge_export_member, charge_export_revision, export_admission_failure,
    export_as_ensemble, export_budget, export_deadline_check, export_disclosed_record,
    export_readable_fact, export_rebuild_failure, frozen_export_member, hidden_export_member,
    load_export_revision,
    pins::{ExportPinsV1, ExportRowIdV1, ExportRowStateV1},
    read_revisions, subject_export_bound, subject_export_read_error, BuildResult,
    BuiltExportMemberV1, ExportBuildErrorV1, ExportLimitsV1, ExportResult,
};
use crate::subject_export::SubjectExportFailureV1;

/// The Events after which a step ends.
pub(super) const EXPORT_STEP_EVENTS: usize = 2_048;
/// The read bytes after which a step ends.
const EXPORT_STEP_BYTES: u64 = 2 * 1024 * 1024;
/// The read calls after which a step ends, however little each reads.
const EXPORT_STEP_CALLS: usize = 256;

/// One member a build makes, in member order.
#[derive(Clone, Copy, Debug)]
pub(super) enum ExportItemV1 {
    Timeline {
        id: TimelineId,
        local_head: u64,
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

/// The Timeline member a build is writing.
struct ExportTimelineWorkV1 {
    meta: TimelineMeta,
    local_head: u64,
    ensemble: bool,
    /// The local sequence of the next Event to read.
    next: u64,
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
    /// Whether the build makes a claim, which records the epochs read.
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
    _holds: Vec<OpenedDataHoldV1>,
    items: Vec<ExportItemV1>,
    current: Option<Box<ExportTimelineWorkV1>>,
    members: Vec<BuiltExportMemberV1>,
    total: usize,
    epochs: Option<BTreeSet<NonZeroU64>>,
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
        Self {
            budget: export_budget(&plan.limits, plan.started),
            limits: plan.limits,
            actor: plan.actor,
            stop,
            keep: plan.keep,
            pins: Arc::new(plan.pins),
            _holds: holds,
            items: plan.items,
            current: None,
            members: Vec::new(),
            total: 0,
            epochs: plan.admits.then(BTreeSet::new),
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
            | ExportBuildErrorV1::Binding(_) => Ok(self.failure(error)),
            _ => self.require_unchanged(host).map(|()| self.failure(error)),
        }
    }

    /// A build refusal as its request answers it.
    fn failure(&self, error: ExportBuildErrorV1) -> SubjectExportFailureV1 {
        if self.epochs.is_some() {
            export_admission_failure(error, &self.limits)
        } else {
            export_rebuild_failure(error, &self.limits)
        }
    }

    fn work_share(&mut self, host: &mut ErasureExecutionHostV1) -> BuildResult<bool> {
        export_deadline_check(self.budget.deadline, Instant::now())?;
        let mut share = ExportStepShareV1::default();
        while share.has_room() {
            let Some(&item) = self.items.get(self.members.len()) else {
                break;
            };
            self.work_next(host, &mut share, item)?;
        }
        if self.members.len() < self.items.len() {
            return Ok(false);
        }
        self.note_member_epochs().map(|()| true)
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
                local_head,
                ensemble,
                available,
            } => self.start_timeline(host, share, (id, local_head, ensemble, available)),
            ExportItemV1::Revision { .. } => self.revision_run(host, share),
        }
    }

    /// Start the member of one Timeline; one that may not be read has no
    /// bytes and is never read.
    fn start_timeline(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        share: &mut ExportStepShareV1,
        (id, local_head, ensemble, available): (TimelineId, u64, bool, bool),
    ) -> BuildResult<()> {
        let row = self
            .pins
            .row(ExportRowIdV1::Timeline(id))
            .ok_or(ExportBuildErrorV1::Internal)?;
        let unread = match row.state {
            ExportRowStateV1::Hidden => Some(hidden_export_member(id)),
            _ => (!available || !row.readable()).then(|| frozen_export_member(id)),
        };
        if let Some(member) = unread {
            let member = if ensemble {
                export_as_ensemble(member, id)
            } else {
                member
            };
            return self.push_member(member);
        }
        let meta = row.meta.clone().ok_or(ExportBuildErrorV1::Internal)?;
        let keep_bytes = self.keep == ExportKeepV1::Bytes;
        let writer = if ensemble {
            ExportMemberWriterV1::ensemble(id, self.actor, local_head, keep_bytes)
        } else {
            let head = ExportEventsHeadV1 {
                timeline_id: id,
                actor_owned: meta.owner == Some(self.actor),
                fork: meta.fork_point.map(|(parent, fork_seq)| ExportForkPointV1 {
                    parent,
                    fork_seq: fork_seq.as_u64(),
                }),
            };
            ExportMemberWriterV1::events(head, self.actor, local_head, keep_bytes)
        };
        let work = ExportTimelineWorkV1 {
            meta,
            local_head,
            ensemble,
            next: 1,
            writer,
            own: OpenedEventsV1::default(),
        };
        self.timeline_call(host, share, Box::new(work))
    }

    /// Read one call of the Timeline member being written, and write its rows.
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
                reads.read_export_timeline_member(
                    &work.meta,
                    first,
                    work.local_head,
                    &mut self.budget,
                )
            })
            .map_err(|error| subject_export_read_error(error, &self.limits))?;
        let events = OpenedEventsV1::new(read);
        let count = events.as_slice().len();
        share.add(count, before - self.budget.remaining_read_bytes);
        self.write_rows(&mut work, events.as_slice())?;
        work.next = first.saturating_add(subject_export_bound(count));
        self.note_call_epochs(host, work.meta.id, (first, work.next))?;
        export_size_check(self.total, work.writer.size(), &self.limits)?;
        if !work.ensemble && self.keep.keeps_events(work.meta.id) {
            work.own.append(events);
        }
        if work.next > work.local_head {
            self.finish_timeline(*work)
        } else {
            self.current = Some(work);
            Ok(())
        }
    }

    fn write_rows(&self, work: &mut ExportTimelineWorkV1, events: &[Event]) -> BuildResult<()> {
        if work.ensemble {
            export_ensemble_rows_from_v1(events, work.next, &export_disclosed_record)
                .map(|rows| work.writer.push_ensemble_rows(&rows))
        } else {
            export_event_rows_from_v1(events, work.next, self.actor)
                .map(|rows| work.writer.push_event_rows(&rows))
        }
        .ok()
        .ok_or(ExportBuildErrorV1::Internal)
    }

    /// The member of a Timeline whose rows are all written.
    ///
    /// Each call's rows were checked against the size bounds as they were
    /// written, so a writer refusal here is an internal failure.
    fn finish_timeline(&mut self, work: ExportTimelineWorkV1) -> BuildResult<()> {
        let ExportTimelineWorkV1 {
            meta,
            ensemble,
            writer,
            own,
            ..
        } = work;
        let written = writer.finish().ok().ok_or(ExportBuildErrorV1::Internal)?;
        let source = if ensemble {
            ExportDataSourceV1::Ensemble(meta.id)
        } else {
            ExportDataSourceV1::Timeline(meta.id)
        };
        let member = BuiltExportMemberV1 {
            row: ExportManifestRowV1 {
                source,
                fact: export_readable_fact(written.withheld),
                content: Some(ExportMemberContentV1 {
                    digest: written.digest,
                    byte_size: written.byte_size,
                }),
            },
            bytes: written.bytes,
            epoch: None,
            #[cfg(target_os = "linux")]
            read: Some(ExportMemberReadBackV1 { meta, events: own }),
        };
        #[cfg(not(target_os = "linux"))]
        drop(own);
        self.push_member(member)
    }

    /// Charge `member` to the running total and add it.
    fn push_member(&mut self, member: BuiltExportMemberV1) -> BuildResult<()> {
        charge_export_member(&mut self.total, member, &self.budget, &self.limits)
            .map(|member| self.members.push(member))
    }

    /// Build the revisions that follow one another, on one port, so that
    /// their person key is looked up once.
    fn revision_run(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        share: &mut ExportStepShareV1,
    ) -> BuildResult<()> {
        read_revisions(host, |port| {
            while share.has_room() {
                let Some(&ExportItemV1::Revision { key, available }) =
                    self.items.get(self.members.len())
                else {
                    break;
                };
                self.revision_member(port, share, (key, available))?;
            }
            Ok(())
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
        let before = self.budget.remaining_read_bytes;
        let revision = open_revision(
            port,
            self.actor,
            (key, readable),
            &mut self.budget,
            &self.limits,
        )?;
        share.add(1, before - self.budget.remaining_read_bytes);
        if readable {
            require_present(&revision)?;
        }
        built_revision_member(self.actor, &revision)
            .map(|member| self.without_unasked_bytes(member))
            .and_then(|member| self.push_member(member))
    }

    /// `member` without its bytes, unless they are asked for.
    fn without_unasked_bytes(&self, mut member: BuiltExportMemberV1) -> BuiltExportMemberV1 {
        if self.keep != ExportKeepV1::Bytes {
            member.bytes = None;
        }
        member
    }

    /// Add the epochs of the commits of one read call, in one range lookup.
    fn note_call_epochs(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        timeline: TimelineId,
        (first, next): (u64, u64),
    ) -> BuildResult<()> {
        let Some(epochs) = self.epochs.as_mut().filter(|_| next > first) else {
            return Ok(());
        };
        export_call_epochs(
            host.gateway_mode_binding(),
            timeline,
            (first, next - 1),
            epochs,
        )
        .and_then(|()| export_deadline_check(self.budget.deadline, Instant::now()))
    }

    /// Add the epochs of the revisions, and hold the whole to its bound.
    fn note_member_epochs(&mut self) -> BuildResult<()> {
        let Some(epochs) = self.epochs.as_mut() else {
            return Ok(());
        };
        epochs.extend(self.members.iter().filter_map(|member| member.epoch));
        if epochs.len() > self.limits.mode_profiles {
            return Err(ExportBuildErrorV1::TooLarge {
                maximum: subject_export_bound(self.limits.mode_profiles),
            });
        }
        Ok(())
    }

    /// The pinned chain of `timeline`, or `None` when a Timeline of it was
    /// not readable at the pin.
    #[cfg(target_os = "linux")]
    pub(crate) fn ancestry(&self, timeline: TimelineId) -> Option<Vec<TimelineMeta>> {
        self.pins.ancestry(timeline)
    }

    /// The own Events kept for `timeline`, taken from its member.
    #[cfg(target_os = "linux")]
    pub(crate) fn take_own_events(&mut self, timeline: TimelineId) -> OpenedEventsV1 {
        self.members
            .iter_mut()
            .filter_map(|member| member.read.as_mut())
            .find(|read| read.meta.id == timeline)
            .map(|read| std::mem::take(&mut read.events))
            .unwrap_or_default()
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
        self.epochs.iter().flatten().copied().collect()
    }
}

/// Open one revision when it is `readable`, and charge it against the build's
/// read total and deadline.
pub(super) fn open_revision(
    port: &dyn GatewayRevisionPortV1,
    actor: EntityId,
    (key, readable): (GatewayRevisionKeyV1, bool),
    budget: &mut ExportReadBudgetV1,
    limits: &ExportLimitsV1,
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
    charge_export_revision(budget, &revision, limits)?;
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

/// Refuse a member being written once it passes `export_member_bytes`, or
/// with the finished `total` passes `export_bytes`.
pub(super) fn export_size_check(
    total: usize,
    size: usize,
    limits: &ExportLimitsV1,
) -> BuildResult<()> {
    let past = |maximum| {
        Err(ExportBuildErrorV1::TooLarge {
            maximum: subject_export_bound(maximum),
        })
    };
    if size > MAX_EXPORT_MEMBER_BYTES_V1 {
        past(MAX_EXPORT_MEMBER_BYTES_V1)
    } else if total.saturating_add(size) > limits.bytes {
        past(limits.bytes)
    } else {
        Ok(())
    }
}

/// Add the commit epochs of the local sequences `first ..= last` of
/// `timeline` to `epochs`.
pub(super) fn export_call_epochs(
    binding: &dyn GatewayModeBindingPortV1,
    timeline: TimelineId,
    (first, last): (u64, u64),
    epochs: &mut BTreeSet<NonZeroU64>,
) -> BuildResult<()> {
    binding
        .load_commit_epochs(timeline, Seq::from_u64(first), Seq::from_u64(last))
        .map(|found| epochs.extend(found))
        .map_err(ExportBuildErrorV1::Binding)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::{CanonicalBytes, EventId, Hash, Kind, SchemaVersion, WallTime};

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

    /// A read call that answers no Event looks up no epoch, so it meets no
    /// deadline either; one that answers an Event meets the passed deadline.
    #[test]
    fn a_call_without_events_looks_up_no_epoch() {
        let mut host = export_host();
        let mut build = fresh_build(&mut host);
        build.budget.deadline = Instant::now();
        let timeline = TimelineId::new();
        assert!(build.note_call_epochs(&mut host, timeline, (1, 1)).is_ok());
        let looked_up = build.note_call_epochs(&mut host, timeline, (1, 2));
        assert!(matches!(
            looked_up,
            Err(ExportBuildErrorV1::DeadlineExceeded)
        ));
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
