//! The export seal of a new Subject Export and the replay records and
//! manifest signature of a read.
//!
//! A new export that can be replayed folds each readable Timeline's full
//! history once, in steps, keeps the results in a seal under the subject's
//! person key and names the seal in its claim. A read never computes a
//! result: it rebuilds the `EXP1` member from the seal and signs the manifest
//! it has just built.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{atomic::AtomicBool, Arc},
    time::{Duration, Instant},
};

use pos_conformance::ExportTimelineResultErrorV1;
use pos_core::{
    CoreError, EntityId, ErasureHostErrorV1, Event, EventId, ExportSealDraftV1, ExportSealErrorV1,
    ExportSealStateV1, KeyRegistryStateV1, TimelineId, TimelineMeta,
};
use pos_crypto::{key_roles::verify_for_role, signing::verifying_key_from_public_key};
use pos_plugin_world::WorldPlugin;
use pos_runtime::{
    decode_export_seal_v1, encode_export_replay_records_v1, encode_export_seal_v1,
    export_event_rows_v1, export_manifest_signature_payload_v1, export_replay_records_v1,
    export_timeline_digest_v1, ErasureExecutionHostV1, ExportClaimV3, ExportDataSourceV1,
    ExportEventRowV1, ExportReadBudgetV1, ExportReadErrorV1, ExportReplayMemberV1,
    ExportReplayReducersV1, ExportReplayReleaseV1, ExportSealResultV1, ExportSealV1,
    ExportSeriesV1, ExportSkipReasonV1, ExportSkippedTimelineV1, HostFoldEntryV1,
};
use rand::RngExt as _;
use ulid::Ulid;

use super::{
    build::{export_changed, require_unstopped, OpenedEventsV1},
    export_ran, export_whole_timelines,
    fold::{before_deadline, TimelineFoldErrorV1, TimelineFoldV1},
    pins::ExportPinsV1,
    BuiltExportMemberV1, ExportBuiltRecordsV1, ExportLimitsV1, ExportResult, NewExportV1,
    StoredExportV1,
};
use crate::{
    executor::{StoreExecutor, StoreExecutorError},
    export_signer::ExportSignerV1,
    subject_export::{SubjectExportFailureV1, SubjectExportSignatureV1},
};

/// The results of one export's Timelines, for its seal.
pub(super) struct FoldedExportV1 {
    plugin_versions: BTreeMap<String, String>,
    results: Vec<ExportSealResultV1>,
    skipped: Vec<ExportSkippedTimelineV1>,
}

/// What one fold step needs of its build.
#[derive(Clone)]
pub(super) struct ExportFoldContextV1 {
    pins: Arc<ExportPinsV1>,
    stop: Arc<AtomicBool>,
    /// The inherited bytes the folds may still read.
    read_bytes: u64,
    /// The folding time the folds have left.
    time_left: Duration,
    /// The deadline of the build.
    deadline: Instant,
}

impl ExportFoldContextV1 {
    /// The instant a part of the fold that starts now must stop at.
    fn part_deadline(&self, now: Instant) -> Instant {
        self.deadline.min(now + self.time_left)
    }
}

/// How far one fold step came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ExportFoldProgressV1 {
    More,
    Folded,
    Skipped(ExportSkipReasonV1),
}

/// One fold step's progress and what it used.
#[derive(Clone, Copy, Debug)]
pub(super) struct ExportFoldStepV1 {
    pub(super) progress: ExportFoldProgressV1,
    read_bytes: u64,
    elapsed: Duration,
}

/// The fold of a new export between its steps: the Timelines still to fold and
/// the results so far.
pub(super) struct ExportFoldV1 {
    actor: EntityId,
    /// The Timelines outside the subject's scope.
    left_out: Arc<BTreeSet<TimelineId>>,
    pending: VecDeque<(Vec<TimelineMeta>, OpenedEventsV1)>,
    folded: FoldedExportV1,
    context: ExportFoldContextV1,
}

/// Plan the fold of the whole Timelines of `new`'s volume, ascending by
/// Timeline. It takes their own Events, which nothing else reads again.
///
/// # Errors
/// The internal-failure arm when the World Reducers are not installed.
pub(super) fn plan_export_fold(new: &mut NewExportV1) -> ExportResult<ExportFoldV1> {
    let whole = export_whole_timelines(&new.export_series());
    let left_out = Arc::clone(&new.left_out);
    let build = &mut new.build;
    let pins = build.pins();
    let mut members = build.take_members();
    let own = export_own_events(&mut members, &whole);
    build.restore_members(members);
    let limits = build.limits();
    world_reducers().map(|reducers| {
        let mut fold = ExportFoldV1 {
            actor: build.actor(),
            left_out,
            pending: VecDeque::new(),
            folded: FoldedExportV1 {
                plugin_versions: reducers.plugin_versions,
                results: Vec::new(),
                skipped: Vec::new(),
            },
            context: ExportFoldContextV1 {
                pins: build.pins(),
                stop: build.stop(),
                read_bytes: limits.replay_read_bytes,
                time_left: limits.replay_time,
                deadline: build.deadline(),
            },
        };
        for (timeline_id, events) in own {
            match pins.ancestry(timeline_id) {
                Some(ancestry) => fold.pending.push_back((ancestry, events)),
                None => fold.skip(timeline_id, ExportSkipReasonV1::AncestorUnreadable),
            }
        }
        fold
    })
}

/// The own Events of each whole `events` Timeline, its parts joined in order.
fn export_own_events(
    members: &mut [BuiltExportMemberV1],
    whole: &dyn Fn(TimelineId) -> bool,
) -> BTreeMap<TimelineId, OpenedEventsV1> {
    let mut own: BTreeMap<TimelineId, OpenedEventsV1> = BTreeMap::new();
    for member in members {
        let source = member.row.source;
        if let (ExportDataSourceV1::Timeline(id, _), Some(read)) = (source, member.read.as_mut()) {
            if whole(id) {
                let events = std::mem::take(&mut read.events);
                own.entry(id).or_default().append(events);
            }
        }
    }
    own
}

impl ExportFoldV1 {
    pub(super) fn context(&self) -> ExportFoldContextV1 {
        self.context.clone()
    }

    /// The next Timeline to fold; none once every one is folded or a limit
    /// passed.
    ///
    /// # Errors
    /// The internal-failure arm when the World Reducers are not installed.
    pub(super) fn next_timeline(&mut self) -> ExportResult<Option<TimelineFoldV1>> {
        if self.context.time_left.is_zero() || Instant::now() >= self.context.deadline {
            self.stop_folding();
        }
        self.pending
            .pop_front()
            .map(|(ancestry, own)| {
                world_reducers().and_then(|reducers| TimelineFoldV1::new(ancestry, own, reducers))
            })
            .transpose()
    }

    /// Name every Timeline not yet folded as past the limit.
    pub(super) fn stop_folding(&mut self) {
        let rest: Vec<TimelineId> = self
            .pending
            .drain(..)
            .filter_map(|(ancestry, _)| ancestry.first().map(|meta| meta.id))
            .collect();
        for timeline_id in rest {
            self.skip(timeline_id, ExportSkipReasonV1::PastLimit);
        }
    }

    pub(super) fn skip(&mut self, timeline_id: TimelineId, reason: ExportSkipReasonV1) {
        self.folded.skipped.push(ExportSkippedTimelineV1 {
            timeline_id,
            reason,
        });
    }

    /// Count what one step used against the limits.
    pub(super) const fn count(&mut self, step: ExportFoldStepV1) {
        self.context.read_bytes = step.read_bytes;
        self.context.time_left = self.context.time_left.saturating_sub(step.elapsed);
    }

    /// The end of one folded Timeline, for a thread that does not hold the
    /// store worker.
    pub(super) fn ending(&self, fold: TimelineFoldV1) -> ExportFoldEndingV1 {
        ExportFoldEndingV1 {
            actor: self.actor,
            left_out: Arc::clone(&self.left_out),
            end: self.context.part_deadline(Instant::now()),
            fold,
        }
    }

    /// Add the result of one Timeline that was ended.
    pub(super) fn add(&mut self, ended: ExportFoldEndedV1) {
        match ended.result {
            Ok(result) => self.folded.results.push(result),
            Err(reason) => self.skip(ended.timeline_id, reason),
        }
        self.context.time_left = self.context.time_left.saturating_sub(ended.elapsed);
    }

    pub(super) fn into_folded(mut self) -> FoldedExportV1 {
        self.folded
            .skipped
            .sort_by_key(|skipped| skipped.timeline_id);
        self.folded
    }
}

/// One folded Timeline whose result is still to take.
pub(super) struct ExportFoldEndingV1 {
    actor: EntityId,
    left_out: Arc<BTreeSet<TimelineId>>,
    end: Instant,
    fold: TimelineFoldV1,
}

/// The result of one Timeline, or why it has none.
#[derive(Clone, Copy)]
pub(super) struct ExportFoldEndedV1 {
    timeline_id: TimelineId,
    result: Result<ExportSealResultV1, ExportSkipReasonV1>,
    elapsed: Duration,
}

impl ExportFoldEndingV1 {
    /// Take the result.
    ///
    /// # Errors
    /// The internal-failure arm.
    pub(super) fn end(self) -> ExportResult<ExportFoldEndedV1> {
        let started = Instant::now();
        let Self {
            actor,
            left_out,
            end,
            fold,
        } = self;
        let folded = fold.finish(|| before_deadline(end));
        let timeline_id = folded.meta.id;
        let result = match folded.result {
            Ok(result) => export_history_is_hidden(
                (actor, &left_out),
                &folded.ancestry,
                folded.history.as_slice(),
            )
            .map(|hidden| {
                Ok(ExportSealResultV1 {
                    timeline_id,
                    event_count: result.event_count,
                    hidden,
                    result_digest: result.result_digest,
                    history_digest: result.history_digest,
                })
            }),
            Err(error) => export_fold_skip(&error).map(Err),
        };
        result.map(|result| ExportFoldEndedV1 {
            timeline_id,
            result,
            elapsed: started.elapsed(),
        })
    }
}

/// Run one fold step of a new export.
///
/// # Errors
/// The retryable store failure once a pinned row changed or a key step asked
/// the build to stop, and the failures of the reads.
pub(super) fn export_fold_step(
    host: &mut ErasureExecutionHostV1,
    fold: &mut TimelineFoldV1,
    context: &ExportFoldContextV1,
) -> ExportResult<ExportFoldStepV1> {
    require_unstopped(&context.stop)?;
    let started = Instant::now();
    let deadline = context.part_deadline(started);
    let mut budget = ExportReadBudgetV1 {
        deadline,
        remaining_read_bytes: context.read_bytes,
    };
    let mut may_continue = || before_deadline(deadline);
    // A part with no time left runs no step, so a fold whose steps do not move
    // on still ends at its limit.
    let stepped = if may_continue() {
        fold.step(host, &mut budget, &mut may_continue)
    } else {
        Err(TimelineFoldErrorV1::Fold(
            ExportTimelineResultErrorV1::Stopped,
        ))
    };
    let progress = match stepped {
        Ok(false) => ExportFoldProgressV1::More,
        Ok(true) => ExportFoldProgressV1::Folded,
        Err(error) => {
            ExportFoldProgressV1::Skipped(export_fold_refusal(host, &context.pins, error)?)
        }
    };
    Ok(ExportFoldStepV1 {
        progress,
        read_bytes: budget.remaining_read_bytes,
        elapsed: started.elapsed(),
    })
}

/// Why a Timeline whose step failed has no result. A refusal that is no limit
/// is recorded only for rows that did not change.
fn export_fold_refusal(
    host: &mut ErasureExecutionHostV1,
    pins: &ExportPinsV1,
    error: TimelineFoldErrorV1,
) -> ExportResult<ExportSkipReasonV1> {
    let skipped = match error {
        TimelineFoldErrorV1::Read(ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen)) => {
            return Err(export_changed());
        }
        TimelineFoldErrorV1::Read(error) => export_history_skip(error),
        TimelineFoldErrorV1::Fold(error) => export_fold_skip(&error),
    };
    if matches!(skipped, Ok(ExportSkipReasonV1::PastLimit)) || pins.unchanged(host)? {
        skipped
    } else {
        Err(export_changed())
    }
}

impl StoreExecutor {
    /// Fold the Timelines of a new export that has a release, one command at
    /// a time, while `wanted` says so before each; `None` once it says no.
    ///
    /// # Errors
    /// The refusals of a fold step and the internal-failure arm.
    pub(crate) async fn fold_new_export(
        &self,
        mut new: NewExportV1,
        wanted: &(dyn Fn() -> bool + Sync),
    ) -> ExportResult<Option<NewExportV1>> {
        if new.release.is_none() {
            return Ok(Some(new));
        }
        let mut fold = plan_export_fold(&mut new)?;
        loop {
            let next = fold.next_timeline()?;
            let Some(timeline) = next else { break };
            let folded = Box::pin(self.fold_export_timeline(&mut fold, timeline, wanted)).await?;
            if !folded {
                return Ok(None);
            }
        }
        new.folded = Some(fold.into_folded());
        Ok(Some(new))
    }

    /// Fold one Timeline to its end; `false` once the export is no longer
    /// wanted. A step that cannot run ends the folding.
    async fn fold_export_timeline(
        &self,
        fold: &mut ExportFoldV1,
        mut timeline: TimelineFoldV1,
        wanted: &(dyn Fn() -> bool + Sync),
    ) -> ExportResult<bool> {
        let id = timeline.timeline();
        while wanted() {
            let context = fold.context();
            let command = self.subject_export_step(move |host| {
                export_fold_step(host, &mut timeline, &context).map(|step| (timeline, step))
            });
            let Some((next, step)) = queued_export_step(command.await)? else {
                fold.skip(id, ExportSkipReasonV1::PastLimit);
                fold.stop_folding();
                return Ok(true);
            };
            fold.count(step);
            match step.progress {
                ExportFoldProgressV1::More => timeline = next,
                ExportFoldProgressV1::Folded => {
                    return end_export_fold(fold, next).await.map(|()| true);
                }
                ExportFoldProgressV1::Skipped(reason) => {
                    fold.skip(id, reason);
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

/// The answer of a step that ran, or `None` for one that could not be queued
/// or passed its command deadline before it ran.
fn queued_export_step<T>(
    command: Result<ExportResult<T>, StoreExecutorError>,
) -> ExportResult<Option<T>> {
    match command {
        Err(StoreExecutorError::Saturated | StoreExecutorError::DeadlineExceeded) => Ok(None),
        ran => export_ran(ran).map(Some),
    }
}

/// Take the result of one folded Timeline off the store worker.
async fn end_export_fold(fold: &mut ExportFoldV1, timeline: TimelineFoldV1) -> ExportResult<()> {
    let ending = fold.ending(timeline);
    tokio::task::spawn_blocking(move || ending.end())
        .await
        .unwrap_or(Err(SubjectExportFailureV1::Internal))
        .map(|ended| fold.add(ended))
}

/// Commit the seal of the folded results of the export that `claim` and
/// `built` make, or answer `None` for an export that has no seal.
///
/// An export has one when the subject has an active person key, is not frozen
/// and holds fewer seals than the limit.
///
/// # Errors
/// The retryable store failure when the seal store cannot answer, the
/// internal-failure arm and the store failures.
pub(super) fn commit_export_fold(
    host: &mut ErasureExecutionHostV1,
    claim: &ExportClaimV3,
    built: &[BuiltExportMemberV1],
    (release, folded): (&ExportReplayReleaseV1, FoldedExportV1),
    limits: &ExportLimitsV1,
) -> ExportResult<Option<[u8; 16]>> {
    let seal = new_seal(release.clone(), folded);
    let members = export_replay_members(&claim.series, built);
    fit_export_seal(seal, &members, limits.replay_records_bytes).map_or(Ok(None), |seal| {
        commit_new_seal(host, claim.actor_entity_id, &seal)
    })
}

/// A fresh set of World Reducers with its Plugin versions.
pub(crate) fn world_reducers() -> ExportResult<ExportReplayReducersV1> {
    HostFoldEntryV1::<WorldPlugin>::world()
        .replay_reducers_v1(&())
        .ok()
        .ok_or(SubjectExportFailureV1::Internal)
}

/// Why a Timeline whose inherited history was not read has no result.
fn export_history_skip(error: ExportReadErrorV1) -> ExportResult<ExportSkipReasonV1> {
    match error {
        ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen)
        | ExportReadErrorV1::Incomplete => Ok(ExportSkipReasonV1::AncestorUnreadable),
        ExportReadErrorV1::ReadBytesExceeded | ExportReadErrorV1::DeadlineExceeded => {
            Ok(ExportSkipReasonV1::PastLimit)
        }
        ExportReadErrorV1::Host(error) => Err(error.into()),
        ExportReadErrorV1::Consent(refusal) => Err(SubjectExportFailureV1::Store(
            CoreError::ConsentAuthority(refusal),
        )),
    }
}

/// Whether the history holds an Event the export withholds, or an ancestor
/// that is outside the subject's scope.
fn export_history_is_hidden(
    (actor, left_out): (EntityId, &BTreeSet<TimelineId>),
    ancestry: &[TimelineMeta],
    history: &[Event],
) -> ExportResult<bool> {
    let count = u64::try_from(history.len()).unwrap_or(u64::MAX);
    export_event_rows_v1(history, count, actor)
        .ok()
        .ok_or(SubjectExportFailureV1::Internal)
        .map(|rows| {
            rows.iter()
                .any(|row| matches!(row, ExportEventRowV1::Withheld(_)))
                || export_has_outside_ancestor((actor, left_out), ancestry)
        })
}

/// Whether an ancestor in `ancestry`, which starts at the Timeline itself, is
/// outside the subject's scope: neither owned by the actor nor a Fork
/// descendant of one that is, through Timelines that are not left out.
fn export_has_outside_ancestor(
    (actor, left_out): (EntityId, &BTreeSet<TimelineId>),
    ancestry: &[TimelineMeta],
) -> bool {
    // From the root down: a Timeline is inside by its own owner or its parent.
    let mut inside = false;
    ancestry.iter().skip(1).rev().any(|meta| {
        inside = !left_out.contains(&meta.id) && (inside || meta.owner == Some(actor));
        !inside
    })
}

/// Why a Timeline whose history gave no result has none. Every pinned row was
/// readable, so a denied Snapshot is a change.
const fn export_fold_skip(error: &ExportTimelineResultErrorV1) -> ExportResult<ExportSkipReasonV1> {
    match error {
        ExportTimelineResultErrorV1::Stopped => Ok(ExportSkipReasonV1::PastLimit),
        ExportTimelineResultErrorV1::Unavailable => Err(export_changed()),
        ExportTimelineResultErrorV1::NonCanonicalOrder
        | ExportTimelineResultErrorV1::Encoding(_) => Err(SubjectExportFailureV1::Internal),
    }
}

/// The seal of `folded` under a fresh secret.
fn new_seal(release: ExportReplayReleaseV1, folded: FoldedExportV1) -> ExportSealV1 {
    ExportSealV1::new(
        rand::rng().random(),
        release,
        folded.plugin_versions,
        folded.results,
        folded.skipped,
    )
}

/// `seal` with only the `kept` results; the others are past the limit.
fn keep_export_results(seal: &ExportSealV1, kept: &BTreeSet<TimelineId>) -> ExportSealV1 {
    let mut seal = seal.clone();
    let (results, cut): (Vec<_>, Vec<_>) = std::mem::take(&mut seal.results)
        .into_iter()
        .partition(|result| kept.contains(&result.timeline_id));
    seal.results = results;
    seal.skipped
        .extend(cut.iter().map(|result| ExportSkippedTimelineV1 {
            timeline_id: result.timeline_id,
            reason: ExportSkipReasonV1::PastLimit,
        }));
    seal.skipped.sort_by_key(|skipped| skipped.timeline_id);
    seal
}

/// The bytes of the `EXP1` member of `seal` beside `members`, and the number
/// of Timelines it names as skipped; `None` when it cannot be encoded.
fn export_records_size(
    seal: &ExportSealV1,
    members: &[ExportReplayMemberV1],
) -> Option<(usize, usize)> {
    // The export ID takes the same bytes whatever it is.
    export_replay_records_v1(EventId::from_ulid(Ulid::nil()), Some(seal), members)
        .and_then(|records| {
            encode_export_replay_records_v1(&records)
                .map(|bytes| (bytes.len(), records.skipped.len()))
        })
        .ok()
}

/// The bytes of the head of an `EXP1` list of `items`.
const fn export_list_head(items: usize) -> usize {
    match items {
        0..=23 => 1,
        24..=255 => 2,
        _ => 3,
    }
}

/// `seal` with each result, ascending by Timeline, that its `EXP1` member
/// still holds in `limit` bytes, or `None` when not even the skipped ones fit.
fn fit_export_seal(
    seal: ExportSealV1,
    members: &[ExportReplayMemberV1],
    limit: usize,
) -> Option<ExportSealV1> {
    let whole = export_records_size(&seal, members);
    if whole.is_some_and(|(bytes, _)| bytes <= limit) {
        return Some(seal);
    }
    let mut kept = BTreeSet::new();
    let (base, named) = export_records_size(&keep_export_results(&seal, &kept), members)
        .filter(|(bytes, _)| *bytes <= limit)?;
    // What each result adds on its own, without the two list heads, so that
    // no result needs the whole member to be encoded again.
    let priced = seal.results.iter().filter_map(|result| {
        let alone = BTreeSet::from([result.timeline_id]);
        let size = export_records_size(&keep_export_results(&seal, &alone), members);
        size.map(|(bytes, rest)| {
            let cost = bytes + export_list_head(named) - export_list_head(rest) - base;
            (result.timeline_id, cost)
        })
    });
    let mut added = 0;
    for (timeline_id, cost) in priced {
        let entries = kept.len() + 1;
        let heads = export_list_head(entries) + export_list_head(named.saturating_sub(entries));
        let size = base + added + cost + heads - export_list_head(0) - export_list_head(named);
        if size <= limit {
            added += cost;
            kept.insert(timeline_id);
        }
    }
    Some(keep_export_results(&seal, &kept))
}

/// Store `seal` under a fresh ID.
///
/// A seal too large to encode or store gives an export without one.
fn commit_new_seal(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    seal: &ExportSealV1,
) -> ExportResult<Option<[u8; 16]>> {
    let seal_id: [u8; 16] = rand::rng().random();
    encode_export_seal_v1(seal)
        .ok()
        .and_then(|bytes| ExportSealDraftV1::try_new(seal_id, actor, bytes).ok())
        .map_or(Ok(None), |draft| {
            host.command_sender()
                .and_then(|mut commands| {
                    commands.with_export_seals(|port| port.commit_export_seal(draft))
                })
                .map_err(SubjectExportFailureV1::from)
                .and_then(|committed| export_seal_commit_outcome(committed, seal_id))
        })
}

/// The retryable failure of a seal store that cannot answer for now.
fn export_seal_unavailable() -> SubjectExportFailureV1 {
    ErasureHostErrorV1::RecoveryUnavailable.into()
}

/// What a seal commit means for its export.
fn export_seal_commit_outcome(
    committed: Result<(), ExportSealErrorV1>,
    seal_id: [u8; 16],
) -> ExportResult<Option<[u8; 16]>> {
    match committed {
        Ok(()) => Ok(Some(seal_id)),
        Err(
            ExportSealErrorV1::SubjectFrozen
            | ExportSealErrorV1::PersonKeyNotActive
            | ExportSealErrorV1::SubjectSealLimit,
        ) => Ok(None),
        Err(ExportSealErrorV1::Unavailable) => Err(export_seal_unavailable()),
        Err(ExportSealErrorV1::InvalidRecord | ExportSealErrorV1::SealExists) => {
            Err(SubjectExportFailureV1::Internal)
        }
    }
}

/// The seal a claim names, or `None` once its content is erased.
pub(super) fn export_loaded_seal(
    loaded: Result<Option<ExportSealStateV1>, ExportSealErrorV1>,
) -> ExportResult<Option<ExportSealV1>> {
    match loaded {
        Ok(Some(ExportSealStateV1::Present(bytes))) => decode_export_seal_v1(&bytes)
            .ok()
            .map(Some)
            .ok_or(SubjectExportFailureV1::Internal),
        Ok(Some(ExportSealStateV1::Erased)) => Ok(None),
        Err(ExportSealErrorV1::Unavailable) => Err(export_seal_unavailable()),
        Ok(None) | Err(_) => Err(SubjectExportFailureV1::Internal),
    }
}

/// The `EXP1` member of a read, for an export that has a seal.
///
/// # Errors
/// The retryable store failure when the seal cannot be opened for now, and
/// the internal-failure arm.
pub(super) fn export_built_records(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
    built: &[BuiltExportMemberV1],
) -> ExportResult<Option<ExportBuiltRecordsV1>> {
    let actor = stored.claim.actor_entity_id;
    stored
        .claim
        .seal_id
        .map(|seal_id| {
            host.command_sender()
                .and_then(|mut commands| {
                    commands.with_export_seals(|port| port.load_export_seal_of(seal_id, actor))
                })
                .map_err(SubjectExportFailureV1::from)
                .and_then(export_loaded_seal)
                .and_then(|seal| {
                    let members = export_replay_members(&stored.claim.series, built);
                    export_records_of(stored.export_id, seal.as_ref(), &members)
                })
        })
        .transpose()
}

/// The `EXP1` member of `seal` beside the Timelines `members`.
fn export_records_of(
    export_id: EventId,
    seal: Option<&ExportSealV1>,
    members: &[ExportReplayMemberV1],
) -> ExportResult<ExportBuiltRecordsV1> {
    export_replay_records_v1(export_id, seal, members)
        .and_then(|records| {
            encode_export_replay_records_v1(&records)
                .map(|bytes| ExportBuiltRecordsV1 { records, bytes })
        })
        .ok()
        .ok_or(SubjectExportFailureV1::Internal)
}

/// The whole `events` Timelines of a volume of `series` whose parts all have
/// bytes.
fn export_replay_members(
    series: &ExportSeriesV1,
    built: &[BuiltExportMemberV1],
) -> Vec<ExportReplayMemberV1> {
    let whole = export_whole_timelines(series);
    let mut parts: BTreeMap<TimelineId, Vec<&BuiltExportMemberV1>> = BTreeMap::new();
    for member in built {
        if let ExportDataSourceV1::Timeline(id, _) = member.row.source {
            parts.entry(id).or_default().push(member);
        }
    }
    parts
        .into_iter()
        .filter(|(id, _)| whole(*id))
        .filter_map(|(id, parts)| export_replay_member(id, &parts))
        .collect()
}

fn export_replay_member(
    timeline_id: TimelineId,
    parts: &[&BuiltExportMemberV1],
) -> Option<ExportReplayMemberV1> {
    let digests: Option<Vec<[u8; 32]>> = parts
        .iter()
        .map(|member| member.row.content.map(|content| content.digest))
        .collect();
    let read = parts.first().and_then(|member| member.read.as_ref())?;
    digests.map(|digests| ExportReplayMemberV1 {
        timeline_id,
        member_digest: export_timeline_digest_v1(&digests),
        fork_seq: read.meta.fork_point.map(|(_, fork_seq)| fork_seq.as_u64()),
    })
}

/// The export key's signature of the manifest with `manifest_digest`.
///
/// # Errors
/// The store failures of the key registry read, and the internal-failure arm
/// when the registry no longer authorizes the key.
pub(super) fn export_manifest_signature(
    host: &mut ErasureExecutionHostV1,
    signer: &ExportSignerV1,
    manifest_digest: [u8; 32],
) -> ExportResult<SubjectExportSignatureV1> {
    host.read_sender()
        .and_then(|mut reads| reads.key_registry())
        .map_err(SubjectExportFailureV1::from)
        .and_then(|registry| {
            registry
                .and_then(|mut registry| {
                    signer
                        .sign_export_manifest(&mut registry, manifest_digest)
                        .ok()
                })
                .ok_or(SubjectExportFailureV1::Internal)
        })
        .map(|signature| SubjectExportSignatureV1 {
            identity: signer.identity(),
            public_key: *signer.public_verification_key().as_bytes(),
            signature: *signature.as_bytes(),
        })
}

/// Whether the export key signs the manifest with `manifest_digest`, as the
/// key registry verifies it.
///
/// A serve without the key, and a registry that does not authorize or verify
/// it, have no signature.
///
/// # Errors
/// The failures of the key registry read.
pub(crate) fn export_manifest_signed(
    host: &mut ErasureExecutionHostV1,
    signer: Option<&ExportSignerV1>,
    manifest_digest: [u8; 32],
) -> Result<bool, ErasureHostErrorV1> {
    host.read_sender()
        .and_then(|mut reads| reads.key_registry())
        .map(|registry| {
            registry.zip(signer).is_some_and(|(registry, signer)| {
                registry_verifies(&registry, signer, manifest_digest)
            })
        })
}

fn registry_verifies(
    registry: &KeyRegistryStateV1,
    signer: &ExportSignerV1,
    manifest_digest: [u8; 32],
) -> bool {
    let identity = signer.identity();
    let payload = export_manifest_signature_payload_v1(manifest_digest);
    let signature = signer
        .sign_export_manifest(&mut registry.clone(), manifest_digest)
        .ok();
    let key = registry
        .key_record(identity)
        .and_then(|record| record.public_verification_key)
        .and_then(|key| verifying_key_from_public_key(&key).ok());
    key.zip(signature).is_some_and(|(key, signature)| {
        verify_for_role(&key, identity, &payload, &signature).is_ok()
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
