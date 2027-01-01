//! The Subject Export store commands (ADR-142, Redmine #1402, slice S2).
//!
//! An export is a series of volumes. Each volume is one claim Event on one root
//! Timeline the host owns, `exports`: `export.request.v1` for the first and
//! `export.volume.v1` for a follow-on. The Timeline is always found by its
//! derived identity, never by its name, and opened (`open_root_timeline`) only
//! when the first claim commits (ADR-142 P21). A claim's ID is the export ID
//! (P26) and its entity is derived from the claim key (P24). Claims are found
//! by indexed reads: by entity, by the correlation that names a predecessor,
//! and by ID.
//!
//! An export is built in short store commands: a pin step, build steps and a
//! final step. The pin step names the rows the build reads and opens nothing.
//! Each build step reads its share of them, so that the worker serves other
//! commands in between. The final step checks every pinned row again before it
//! answers or writes:
//!
//! - `lookup_subject_export` finds the claim of a key (section 7 step 5);
//! - `pin_new_export` and `finish_new_export` re-run the lookup and check the
//!   predecessor of a follow-on, or else the per-minute quota and the ceiling;
//!   the first pins the items from the start of the volume, the second opens
//!   the Timeline and appends the claim (step 7);
//! - `pin_export_page` and `finish_export_page` rebuild the members of the
//!   pinned cut and answer one page of them (section 8);
//! - `lookup_subject_export_member`, `pin_export_member` and
//!   `finish_export_member` find a member by its index and build it alone, or
//!   the whole manifest for index 0 (section 9).
//!
//! The counterfactual Timelines are no `events` members. When a request
//! includes `ensemble`, the actor's results root is the last item, `EXC2`
//! parts that disclose its request and result records.
//!
//! A member is never stored: its bytes are recomputed from the immutable
//! Events up to the pinned head and from the current revision and freeze
//! state (D6). An export that can be replayed also has a seal, which holds
//! the results its `EXP1` member publishes. Every inconsistency the store can
//! show is the closed internal-failure arm (P32), which appends nothing.

use std::{
    collections::{BTreeSet, HashMap},
    num::NonZeroU64,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use pos_core::{
    subject_exports_timeline, ArtifactRedactionStateV1, CanonicalBytes, ConsentAuthorityErrorV1,
    CoreError, EntityId, ErasureHostErrorV1, Event, EventDraft, EventId, GatewayModeBindingErrorV1,
    GatewayModeBindingHistoryEntryV1, GatewayModeBindingPortV1, GatewayModeBindingRecordV1,
    GatewayRevisionErrorV1, GatewayRevisionKeyV1, GatewayRevisionPortV1, HostTimelineScopeRowV1,
    Kind, Seq, Timeline, TimelineId, TimelineMeta, GATEWAY_REVISION_ERASURE_MAX_V1,
};
use pos_runtime::{
    decode_export_claim_v3, encode_export_claim_v3, encode_export_manifest_v3,
    encode_export_revision_member_v1, evaluate_export_manifest_v3, export_claim_entity_v1,
    export_lifecycle_v1, export_manifest_digest_v3, export_manifest_ref_v1,
    export_member_digest_v1, export_member_ref_v1, export_record_digest_v1,
    export_replay_records_ref_v1, export_source_class_v1, export_successor_correlation_v1,
    subject_export_provenance_digest_v1, subject_export_request_digest_v1, ErasureExecutionHostV1,
    ErasureReadSenderV1, ExportClaimRevisionV1, ExportClaimTimelineV1, ExportClaimV3,
    ExportDataSourceV1, ExportEvaluationV1, ExportIncludeV1, ExportManifestMemberV3,
    ExportManifestRowV1, ExportManifestV3, ExportMemberContentV1, ExportPartPositionV1,
    ExportPositionV1, ExportProvenanceInputV1, ExportReadBudgetV1, ExportReadErrorV1,
    ExportReplayRecordsV1, ExportReplayReleaseV1, ExportRevisionMemberV1, ExportSeriesV1,
    SubjectExportClassV1, SubjectExportErrorV1, SubjectExportMemberFactV1,
    EXPORT_READ_EVENT_OVERHEAD_V1, EXPORT_REPLAY_TIME_LIMIT_V1, MAX_EXPORT_BYTES_V1,
    MAX_EXPORT_DATA_MEMBERS_V1, MAX_EXPORT_MEMBER_BYTES_V1, MAX_EXPORT_MODE_PROFILES_V1,
    MAX_EXPORT_PART_READ_BYTES_V1, MAX_EXPORT_READ_BYTES_V1, MAX_EXPORT_REPLAY_READ_BYTES_V1,
    MAX_EXPORT_REPLAY_RECORDS_BYTES_V1, SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
    SUBJECT_EXPORT_VOLUME_EVENT_TYPE_V1,
};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::{
    export_signer::ExportSignerV1,
    host_timelines::ResultsRootsV1,
    subject_export::{
        SubjectExportCursorV1, SubjectExportFailureV1, SubjectExportMemberItemV1,
        SubjectExportPageV1, SubjectExportSeriesV1, SUBJECT_EXPORTS_TIMELINE_NAME,
    },
    GatewayError,
};

pub mod build;
#[cfg(target_os = "linux")]
pub mod fold;
mod pins;
mod volume;
#[cfg(target_os = "linux")]
pub(crate) use build::OpenedEventsV1;
pub(crate) use build::{ExportBuildV1, ExportKeepV1};
use build::{ExportItemV1, ExportPlanV1};
#[cfg(target_os = "linux")]
pub(crate) use fold::{before_deadline, FoldedTimelineV1, TimelineFoldErrorV1, TimelineFoldV1};
use pins::{ExportPinsV1, ExportRowIdV1, ExportRowV1};
#[cfg(target_os = "linux")]
pub mod replay;
#[cfg(target_os = "linux")]
use replay::{commit_export_fold, export_built_records, export_manifest_signature, FoldedExportV1};
#[cfg(target_os = "linux")]
pub mod replayed;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use drivers::rebuild_replay_export;
#[cfg(test)]
pub(crate) use drivers::{
    build_subject_export_member, commit_subject_export, read_subject_export_page,
};
#[cfg(target_os = "linux")]
pub(crate) use replay::{export_manifest_signed, world_reducers};
#[cfg(target_os = "linux")]
pub(crate) use replayed::{
    is_erased_history, replay_export_claim, ReplayExportQueryV1, ReplayExportRecordV1,
    ReplayExportV1,
};

use super::consent_read::{core_error, is_frozen, FencedReadErrorV1};
#[cfg(target_os = "linux")]
use super::counterfactual::{
    claim_records::{ENSEMBLE_RESULT_EVENT_TYPE, RESULT_EVENT_TYPE},
    commit::CONTENT_EVENT_TYPE,
    records::{
        replay::{ReplayContentV1, ReplayResultRecordV1},
        EnsembleContentV1, EnsembleResultRecordV1, ForkContentV1, MemberResultV1,
    },
    timelines::CounterfactualTimelinesV1,
};
use super::scenario_room::room_timelines;
use super::{
    await_command_result, host_error_to_core, CommandLifecycle, ExecutorState, ExecutorStore,
    StoreExecutor, StoreExecutorError, WorkerCommandV1,
};
#[cfg(target_os = "linux")]
use std::sync::RwLock;

/// The fixed per-minute quota window (P33).
const EXPORT_QUOTA_WINDOW: Duration = Duration::from_mins(1);
/// The most members one page lists (`page_items`).
const EXPORT_PAGE_ITEMS: usize = 100;
/// The most withheld entries one page carries (`withheld_members`, P45).
const EXPORT_WITHHELD_MEMBERS: usize = 64;

type ExportResult<T> = Result<T, SubjectExportFailureV1>;

impl From<FencedReadErrorV1> for SubjectExportFailureV1 {
    fn from(error: FencedReadErrorV1) -> Self {
        Self::Store(core_error(error))
    }
}

impl From<ErasureHostErrorV1> for SubjectExportFailureV1 {
    fn from(error: ErasureHostErrorV1) -> Self {
        Self::Store(host_error_to_core(error))
    }
}

/// The bounds one export admission and build run under (ADR-142 P15, P23,
/// P28 and P33).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ExportLimitsV1 {
    /// The most data members of one volume.
    pub(crate) data_members: usize,
    /// The most encoded data-member bytes of one volume (`export_bytes`).
    pub(crate) bytes: usize,
    /// The most bytes one volume is read from (`export_read_bytes`).
    pub(crate) read_bytes: u64,
    /// The most produced-under epochs of one volume (`export_mode_profiles`).
    pub(crate) mode_profiles: usize,
    /// The most encoded bytes of one part (`export_member_bytes`).
    pub(crate) part_bytes: usize,
    /// The most bytes one part is read from.
    pub(crate) part_read_bytes: u64,
    /// The most series of the `exports` Timeline (`exports_per_store`).
    pub(crate) exports: usize,
    /// The most new series of one Principal per window (`exports_per_minute`).
    pub(crate) per_minute: u32,
    /// The time the member work of one build may take, from the start of its
    /// pin step.
    pub(crate) build_budget: Duration,
    /// The most bytes of inherited Events one export folds for its results.
    pub(crate) replay_read_bytes: u64,
    /// The time all folds of one new export have together.
    pub(crate) replay_time: Duration,
    /// The most bytes of the `EXP1` member of a new export.
    pub(crate) replay_records_bytes: usize,
}

impl ExportLimitsV1 {
    /// The served limits of ADR-142.
    pub(crate) const SERVED: Self = Self {
        data_members: MAX_EXPORT_DATA_MEMBERS_V1,
        bytes: MAX_EXPORT_BYTES_V1,
        read_bytes: MAX_EXPORT_READ_BYTES_V1,
        mode_profiles: MAX_EXPORT_MODE_PROFILES_V1,
        part_bytes: MAX_EXPORT_MEMBER_BYTES_V1,
        part_read_bytes: MAX_EXPORT_PART_READ_BYTES_V1,
        exports: 1_024,
        per_minute: 8,
        build_budget: Duration::from_secs(8),
        replay_read_bytes: MAX_EXPORT_REPLAY_READ_BYTES_V1,
        replay_time: EXPORT_REPLAY_TIME_LIMIT_V1,
        replay_records_bytes: MAX_EXPORT_REPLAY_RECORDS_BYTES_V1,
    };

    /// The build budget in microseconds, as a passed deadline reports it.
    fn export_budget_micros(&self) -> u64 {
        u64::try_from(self.build_budget.as_micros()).unwrap_or(u64::MAX)
    }
}

/// The per-Principal fixed-window quota of new export claims (P33).
///
/// It is held in memory and checked and counted only inside the commit
/// command, so the count is exact; exact retries and refused requests are
/// never counted.
#[derive(Debug, Default)]
pub(crate) struct ExportQuotaV1 {
    windows: HashMap<[u8; 16], (Instant, u32)>,
}

impl ExportQuotaV1 {
    /// The window of `principal_id` at `now`, opened afresh once it closed.
    fn export_quota_window(&mut self, principal_id: [u8; 16], now: Instant) -> &mut (Instant, u32) {
        let window = self.windows.entry(principal_id).or_insert((now, 0));
        if now >= window.0 + EXPORT_QUOTA_WINDOW {
            *window = (now, 0);
        }
        window
    }

    /// Whether `principal_id` may commit a new claim at `now` under `limit`.
    ///
    /// # Errors
    /// The time left in the window once its claims are used.
    fn check_export_quota(
        &mut self,
        principal_id: [u8; 16],
        now: Instant,
        limit: u32,
    ) -> Result<(), Duration> {
        let (opened, count) = *self.export_quota_window(principal_id, now);
        if count < limit {
            Ok(())
        } else {
            Err((opened + EXPORT_QUOTA_WINDOW).saturating_duration_since(now))
        }
    }

    /// Count one committed claim of `principal_id` at `now`.
    fn count_export_claim(&mut self, principal_id: [u8; 16], now: Instant) {
        self.export_quota_window(principal_id, now).1 += 1;
    }
}

/// One fresh admission as the Gateway decided it: the caller, the request
/// and the consent its decision was taken under.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExportCommitV1 {
    pub(crate) principal_id: [u8; 16],
    pub(crate) actor: EntityId,
    pub(crate) include: ExportIncludeV1,
    /// The volume this one continues, `None` for a new series.
    pub(crate) continue_from: Option<EventId>,
    pub(crate) claim_key: [u8; 32],
    pub(crate) consent_ref: EventId,
    pub(crate) consent_digest: [u8; 32],
}

impl ExportCommitV1 {
    /// This request under the consent of the decision taken for its final
    /// step.
    pub(crate) const fn under(self, (consent_ref, consent_digest): (EventId, [u8; 32])) -> Self {
        Self {
            consent_ref,
            consent_digest,
            ..self
        }
    }
}

/// What the commit command admits a fresh claim against.
pub(crate) struct ExportAdmissionV1 {
    pub(crate) limits: ExportLimitsV1,
    pub(crate) quota: Arc<Mutex<ExportQuotaV1>>,
    pub(crate) excluded: ExportExcludedV1,
    /// What the installed release answers for a replayable export; `None`
    /// gives an export without a seal.
    pub(crate) release: Option<ExportReplayReleaseV1>,
}

/// The Timelines that are no `events` member of any export.
pub(crate) struct ExportExcludedV1 {
    /// The host Timelines.
    pub(crate) host_roots: Vec<TimelineId>,
    /// The counterfactual Timelines, read inside the commit command so that
    /// a Fork created before it is left out.
    #[cfg(target_os = "linux")]
    pub(crate) counterfactual: Arc<RwLock<CounterfactualTimelinesV1>>,
}

impl ExportExcludedV1 {
    /// The excluded Timelines of one export of `actor`, its results roots of
    /// every epoch among them: only the current one is a member, and only the
    /// `ensemble` one.
    fn export_excluded_timelines(
        &self,
        actor: EntityId,
        roots: &ResultsRootsV1,
    ) -> Vec<TimelineId> {
        let mut excluded = self.host_roots.clone();
        excluded.extend(roots.every(actor));
        // No counterfactual Timeline is created without the executor.
        #[cfg(target_os = "linux")]
        excluded.extend(
            self.counterfactual
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .timelines(),
        );
        excluded
    }
}

/// The results root of `actor` before their second key.
#[cfg(test)]
pub(crate) fn export_results_root(actor: EntityId) -> TimelineId {
    crate::host_timelines::actor_results_root(actor.inner(), 1)
}

/// Whether `timeline` is that root.
#[cfg(test)]
pub(crate) fn is_export_results_root(actor: EntityId, timeline: TimelineId) -> bool {
    timeline == export_results_root(actor)
}

/// A committed export: its ID and its claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AdmittedExportV1 {
    pub(crate) export_id: EventId,
    pub(crate) claim: ExportClaimV3,
}

/// One read of an export page by the acting Principal and entity.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExportPageReadV1 {
    pub(crate) export_id: EventId,
    pub(crate) principal_id: [u8; 16],
    pub(crate) actor: EntityId,
    pub(crate) cursor: Option<SubjectExportCursorV1>,
}

/// One read of an export member by its index.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExportMemberReadV1 {
    pub(crate) export_id: EventId,
    pub(crate) principal_id: [u8; 16],
    pub(crate) actor: EntityId,
    pub(crate) index: u64,
}

/// One Timeline of a fresh cut, from the local sequence of its first row.
struct ExportCutTimelineV1 {
    id: TimelineId,
    first: u64,
    local_head: u64,
    /// Whether it is readable.
    available: bool,
}

/// The items of a fresh cut, in member order: the `events` Timelines, then the
/// revisions, then the results root of the `ensemble` member; and the
/// Timelines that are outside the subject's scope.
#[derive(Default)]
struct ExportCutV1 {
    events: Vec<ExportCutTimelineV1>,
    revisions: Vec<GatewayRevisionKeyV1>,
    ensemble: Option<ExportCutTimelineV1>,
    #[cfg(target_os = "linux")]
    left_out: BTreeSet<TimelineId>,
}

/// One stored claim, as a read finds it.
pub(crate) struct StoredExportV1 {
    export_id: EventId,
    seq: Seq,
    claim: ExportClaimV3,
    payload: Vec<u8>,
    roots: ResultsRootsV1,
}

/// One built data member: its manifest row, its bytes when they are asked
/// for, and for a stored revision the epoch it was committed under.
struct BuiltExportMemberV1 {
    row: ExportManifestRowV1,
    /// Opened data, wiped when dropped.
    bytes: Option<Zeroizing<Vec<u8>>>,
    /// Whether the digest of the content is still to be taken from `bytes`.
    unhashed: bool,
    epoch: Option<NonZeroU64>,
    /// The Timeline read behind the member.
    #[cfg(target_os = "linux")]
    read: Option<ExportMemberReadBackV1>,
}

/// The metadata one Timeline member was built from, with its own-segment
/// Events while a fold will read them.
#[cfg(target_os = "linux")]
struct ExportMemberReadBackV1 {
    meta: TimelineMeta,
    events: OpenedEventsV1,
}

/// The rebuilt `EXP1` member and its bytes.
struct ExportBuiltRecordsV1 {
    records: ExportReplayRecordsV1,
    bytes: Vec<u8>,
}

/// Every data member of a pinned cut, rebuilt, with its manifest.
struct RebuiltExportV1 {
    members: Vec<BuiltExportMemberV1>,
    produced_under: Vec<GatewayModeBindingRecordV1>,
    manifest_bytes: Vec<u8>,
    evaluation: ExportEvaluationV1,
    records: Option<ExportBuiltRecordsV1>,
}

/// Why a build stops; admission and reads answer it differently (P30, P32).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExportBuildErrorV1 {
    /// The host refused or failed a read.
    Host(ErasureHostErrorV1),
    /// The consent authority refused a read.
    Consent(ConsentAuthorityErrorV1),
    /// The store is inconsistent with the pinned cut.
    Internal,
    /// The build's own deadline passed.
    DeadlineExceeded,
    /// The binding port failed a commit-epoch lookup.
    Binding(GatewayModeBindingErrorV1),
    /// A pinned row no longer answers as it did at the pin.
    Changed,
}

type BuildResult<T> = Result<T, ExportBuildErrorV1>;

/// One boxed Subject Export operation on the erasure host.
type ExportOperationV1<T> = Box<dyn FnOnce(&mut ErasureExecutionHostV1) -> ExportResult<T> + Send>;

/// One Subject Export operation and its reply, run as a Write-class command
/// so its lookups, build and append are linearised with every other store
/// write. Only the test-only `Generic` and `Gateway` stores lack an erasure
/// host; they answer as an unrecovered host.
struct ExportCommandV1<T> {
    operation: ExportOperationV1<T>,
    reply: oneshot::Sender<Result<ExportResult<T>, StoreExecutorError>>,
}

impl<T: Send + 'static> WorkerCommandV1 for ExportCommandV1<T> {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self { operation, reply } = *self;
        let result = match &mut state.store {
            ExecutorStore::Host(host, _) => operation(host),
            #[cfg(test)]
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => {
                Err(ErasureHostErrorV1::RecoveryUnavailable.into())
            }
        };
        drop(reply.send(Ok(result)));
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

impl StoreExecutor {
    /// Run one Subject Export operation on the store worker.
    pub(crate) async fn subject_export_command<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut ErasureExecutionHostV1) -> ExportResult<T> + Send + 'static,
    ) -> Result<ExportResult<T>, StoreExecutorError> {
        submit!(self, |reply| super::Command::Action(Box::new(
            ExportCommandV1 {
                operation: Box::new(operation),
                reply
            }
        )))
    }

    /// Run `operation` on the store worker as one Read-class command; `None`
    /// when it did not run.
    #[cfg(target_os = "linux")]
    pub(crate) async fn run_read_step<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut ErasureExecutionHostV1) -> T + Send + 'static,
    ) -> Option<T> {
        let command = self.subject_export_step(move |host| Ok(operation(host)));
        command.await.ok().and_then(Result::ok)
    }

    /// Run one build step on the store worker, as a Read-class command.
    async fn subject_export_step<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut ErasureExecutionHostV1) -> ExportResult<T> + Send + 'static,
    ) -> Result<ExportResult<T>, StoreExecutorError> {
        submit!(self, |reply| super::Command::ReadAction(Box::new(
            ExportCommandV1 {
                operation: Box::new(operation),
                reply
            }
        )))
    }

    /// Do the member work of `build`, one command at a time, while `wanted`
    /// says so before each of them; `None` once it says no, with everything
    /// the build held dropped.
    ///
    /// # Errors
    /// The refusal of a step, and the store failures of a command that did
    /// not run.
    pub(crate) async fn run_export_build(
        &self,
        mut build: ExportBuildV1,
        wanted: &(dyn Fn() -> bool + Sync),
    ) -> ExportResult<Option<ExportBuildV1>> {
        while wanted() {
            let step =
                self.subject_export_step(move |host| build.step(host).map(|done| (build, done)));
            let (mut next, done) = export_ran(step.await)?;
            next.hash_parts();
            if done {
                return Ok(Some(next));
            }
            build = next;
        }
        Ok(None)
    }

    /// The member work of a new export, then its fold, one command at a
    /// time while `wanted` says so before each; `None` once it says no.
    ///
    /// # Errors
    /// As [`Self::run_export_build`], and the refusals of a fold step.
    pub(crate) async fn build_new_export(
        &self,
        mut new: NewExportV1,
        wanted: &(dyn Fn() -> bool + Sync),
    ) -> ExportResult<Option<NewExportV1>> {
        let Some(build) = Box::pin(self.run_export_build(new.build, wanted)).await? else {
            return Ok(None);
        };
        new.build = build;
        new.drop_release_without_whole_timeline();
        #[cfg(target_os = "linux")]
        {
            Box::pin(self.fold_new_export(new, wanted)).await
        }
        // Only Linux builds fold.
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Some(new))
        }
    }
}

/// The answer of a command that ran, or the failure of one that did not.
fn export_ran<T>(command: Result<ExportResult<T>, StoreExecutorError>) -> ExportResult<T> {
    command.unwrap_or_else(|error| Err(GatewayError::from(error).into()))
}

/// The claim of `commit`'s key, if one committed (section 7 step 5).
///
/// # Errors
/// [`SubjectExportFailureV1::IdempotencyConflict`] for a claim of another
/// request, the internal-failure arm for a corrupt payload, and the store
/// failures of the read.
pub(crate) fn lookup_subject_export(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
) -> ExportResult<Option<AdmittedExportV1>> {
    export_timeline_recorded(host).and_then(|recorded| {
        if !recorded {
            return Ok(None);
        }
        let entity = export_claim_entity_v1(&commit.claim_key);
        host.read_fenced(|reads| reads.export_claim_by_entity(subject_exports_timeline(), entity))
            .map_err(SubjectExportFailureV1::from)
            .and_then(|found| export_retried_claim(host, commit, found))
    })
}

/// The claim `found` under the key of `commit`, when it is of the same
/// request: the request digest it recomputes from the stored classes and
/// predecessor equals the presented request's (P24).
fn export_retried_claim(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    found: Option<Event>,
) -> ExportResult<Option<AdmittedExportV1>> {
    let Some(event) = found else {
        return Ok(None);
    };
    let roots = export_roots(host)?;
    let claim = export_claim_of(&event, &roots)?;
    let stored = subject_export_request_digest_v1(claim.include, claim.series.previous_export_id);
    (stored == subject_export_request_digest_v1(commit.include, commit.continue_from))
        .then_some(Some(AdmittedExportV1 {
            export_id: event.id,
            claim,
        }))
        .ok_or(SubjectExportFailureV1::IdempotencyConflict)
}

/// The series field of the volume `commit` asks for, without its `next`.
///
/// # Errors
/// [`SubjectExportFailureV1::NotFound`] for a predecessor that is unknown or
/// another caller's, [`SubjectExportFailureV1::InvalidContinuation`] for one
/// that is the last volume or includes other classes, and
/// [`SubjectExportFailureV1::IdempotencyConflict`] for one that has a
/// successor.
fn export_series_of(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
) -> ExportResult<ExportSeriesV1> {
    let Some(previous) = commit.continue_from else {
        return Ok(ExportSeriesV1::first_volume(None));
    };
    let stored = stored_subject_export(host, previous, commit.principal_id, commit.actor)?;
    let series = stored.claim.series;
    let start = series
        .next
        .filter(|_| stored.claim.include == commit.include)
        .ok_or(SubjectExportFailureV1::InvalidContinuation)?;
    if export_successor(host, previous)?.is_some() {
        return Err(SubjectExportFailureV1::IdempotencyConflict);
    }
    Ok(ExportSeriesV1 {
        series_id: Some(series.series_id.unwrap_or(previous)),
        volume: series.volume.saturating_add(1),
        previous_export_id: Some(previous),
        start: Some(start),
        next: None,
    })
}

/// The export ID of the volume after `previous`, if one committed.
fn export_successor(
    host: &mut ErasureExecutionHostV1,
    previous: EventId,
) -> ExportResult<Option<EventId>> {
    let correlation = export_successor_correlation_v1(previous);
    host.read_fenced(|reads| {
        reads.export_claim_by_correlation(subject_exports_timeline(), correlation)
    })
    .map(|found| found.map(|event| event.id))
    .map_err(SubjectExportFailureV1::from)
}

/// What the pin step of a new export found.
pub(crate) enum ExportPinV1 {
    /// A claim of this request is already committed.
    Retried(Box<AdmittedExportV1>),
    Build(Box<NewExportV1>),
}

/// A new volume between its pin step and its final step.
pub(crate) struct NewExportV1 {
    pub(crate) build: ExportBuildV1,
    /// Its series field, without its `next`.
    series: ExportSeriesV1,
    /// The Timelines outside the subject's scope.
    #[cfg(target_os = "linux")]
    left_out: Arc<BTreeSet<TimelineId>>,
    /// What the installed release answers, for an export whose Timelines are
    /// folded for its results.
    release: Option<ExportReplayReleaseV1>,
    #[cfg(target_os = "linux")]
    folded: Option<FoldedExportV1>,
}

impl NewExportV1 {
    /// A volume that holds no whole readable Timeline has no seal.
    pub(crate) fn drop_release_without_whole_timeline(&mut self) {
        let whole = export_whole_timelines(&self.export_series());
        let readable = self.build.members().iter().any(|member| {
            matches!(member.row.source, ExportDataSourceV1::Timeline(id, _) if whole(id))
                && member.row.content.is_some()
        });
        self.release = self.release.take().filter(|_| readable);
    }

    /// The series field of the volume as it was built.
    fn export_series(&self) -> ExportSeriesV1 {
        ExportSeriesV1 {
            next: self.build.next_position(),
            ..self.series
        }
    }
}

/// Whether a volume of `series` holds the whole of a Timeline it lists: its
/// start does not continue it and its `next` does not cut it.
fn export_whole_timelines(series: &ExportSeriesV1) -> impl Fn(TimelineId) -> bool + use<> {
    let cut = [series.start, series.next].map(|position| {
        position.and_then(|position| match position {
            ExportPositionV1::Timeline(part) | ExportPositionV1::Root(part) => {
                (part.first_local_seq > 1).then_some(part.timeline_id)
            }
            ExportPositionV1::Revision(_) => None,
        })
    });
    move |timeline| !cut.contains(&Some(timeline))
}

/// The pin step of `createExport`.
///
/// It runs the claim lookup first: a claim of the same request is the exact
/// retry, one of another request a conflict. A follow-on is checked against
/// its predecessor, and a new series against the per-minute quota and the
/// ceiling; then the items are pinned under a deadline `build_budget` after
/// `now`. No content is opened.
///
/// # Errors
/// The refusals of section 7, the internal-failure arm and the store
/// failures.
pub(crate) fn pin_new_export(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    admission: &ExportAdmissionV1,
    now: Instant,
) -> ExportResult<ExportPinV1> {
    if let Some(admitted) = lookup_subject_export(host, commit)? {
        return Ok(ExportPinV1::Retried(Box::new(admitted)));
    }
    let series = export_series_of(host, commit)?;
    if commit.continue_from.is_none() {
        require_export_admission(host, admission, commit, now)?;
    }
    pin_new_cut(host, commit, (admission, series), now).map(|new| ExportPinV1::Build(Box::new(new)))
}

/// Whether one more series of `commit` is within its quota and the ceiling.
fn require_export_admission(
    host: &mut ErasureExecutionHostV1,
    admission: &ExportAdmissionV1,
    commit: &ExportCommitV1,
    now: Instant,
) -> ExportResult<()> {
    admission
        .quota
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .check_export_quota(commit.principal_id, now, admission.limits.per_minute)
        .map_err(|retry_after| SubjectExportFailureV1::QuotaExceeded { retry_after })
        .and_then(|()| require_export_headroom(host, admission.limits.exports))
}

/// The ceiling of P23: one more series must fit `exports_per_store`.
fn require_export_headroom(host: &mut ErasureExecutionHostV1, maximum: usize) -> ExportResult<()> {
    export_claim_count(host, maximum).and_then(|count| {
        (count < maximum)
            .then_some(())
            .ok_or(SubjectExportFailureV1::StoreFull)
    })
}

/// The claims the store records, counted up to `maximum`.
fn export_claim_count(host: &mut ErasureExecutionHostV1, maximum: usize) -> ExportResult<usize> {
    let count = if export_timeline_recorded(host)? {
        host.read_fenced(|reads| reads.export_request_count(subject_exports_timeline(), maximum))?
    } else {
        0
    };
    Ok(count)
}

/// Pin the items of a fresh request from the start of its volume, in member
/// order.
fn pin_new_cut(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    (admission, series): (&ExportAdmissionV1, ExportSeriesV1),
    now: Instant,
) -> ExportResult<NewExportV1> {
    let limits = admission.limits;
    let roots = export_roots(host)?;
    let cut = export_full_cut(
        host,
        commit,
        (&admission.excluded, &roots),
        (series.start, &limits),
    )?;
    let mut pins = ExportPinsV1::new(commit.actor);
    let mut items = Vec::new();
    for timeline in &cut.events {
        items.push(pin_cut_timeline(host, &mut pins, timeline, false)?);
    }
    let readable = items.iter().any(|item| export_item_readable(&pins, item));
    for key in cut.revisions {
        items.push(pin_cut_revision(host, &mut pins, key)?);
    }
    if let Some(root) = &cut.ensemble {
        items.push(pin_cut_timeline(host, &mut pins, root, true)?);
    }
    #[cfg(target_os = "linux")]
    let release = admission.release.clone().filter(|_| readable);
    #[cfg(not(target_os = "linux"))]
    let release: Option<ExportReplayReleaseV1> = {
        let _ = readable;
        None
    };
    let plan = ExportPlanV1 {
        limits,
        actor: commit.actor,
        started: now,
        keep: export_creation_keep(release.is_some()),
        pins,
        items,
        admits: true,
    };
    Ok(NewExportV1 {
        build: ExportBuildV1::new(host, plan),
        series,
        #[cfg(target_os = "linux")]
        left_out: Arc::new(cut.left_out),
        release,
        #[cfg(target_os = "linux")]
        folded: None,
    })
}

const fn export_creation_keep(folds: bool) -> ExportKeepV1 {
    if folds {
        ExportKeepV1::FoldEvents
    } else {
        ExportKeepV1::Nothing
    }
}

/// Pin one Timeline of a fresh cut.
fn pin_cut_timeline(
    host: &mut ErasureExecutionHostV1,
    pins: &mut ExportPinsV1,
    timeline: &ExportCutTimelineV1,
    ensemble: bool,
) -> ExportResult<ExportItemV1> {
    pins.pin_timeline(host, timeline.id)
        .map(|()| ExportItemV1::Timeline {
            id: timeline.id,
            first: timeline.first,
            local_head: timeline.local_head,
            last: None,
            ensemble,
            available: timeline.available,
        })
}

/// Pin one revision of a fresh cut; it is available when it may be opened.
fn pin_cut_revision(
    host: &mut ErasureExecutionHostV1,
    pins: &mut ExportPinsV1,
    key: GatewayRevisionKeyV1,
) -> ExportResult<ExportItemV1> {
    let row = ExportRowIdV1::Revision(key);
    pins.pin_row(host, row).map(|()| ExportItemV1::Revision {
        key,
        available: pins.row(row).is_some_and(ExportRowV1::readable),
    })
}

/// Whether the build will read `item`'s Timeline.
fn export_item_readable(pins: &ExportPinsV1, item: &ExportItemV1) -> bool {
    matches!(
        *item,
        ExportItemV1::Timeline {
            id,
            available: true,
            ..
        } if pins
            .row(ExportRowIdV1::Timeline(id))
            .is_some_and(ExportRowV1::readable)
    )
}

/// The final step of `createExport`.
///
/// It looks the claim up and checks the predecessor, or the quota and the
/// ceiling, again, then the row check; then it writes the seal, opens the
/// `exports` Timeline if it is absent, appends the claim and only then counts
/// a new series.
///
/// # Errors
/// The retryable store failure when a pinned row changed, the refusals of
/// section 7, the internal-failure arm and the store failures; nothing is
/// appended on any of them.
pub(crate) fn finish_new_export(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    admission: &ExportAdmissionV1,
    mut new: NewExportV1,
    now: Instant,
) -> ExportResult<AdmittedExportV1> {
    if let Some(admitted) = lookup_subject_export(host, commit)? {
        return Ok(admitted);
    }
    let first_volume = commit.continue_from.is_none();
    let mut quota = admission
        .quota
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    require_export_still_admitted(host, commit, admission, &mut quota, now)?;
    new.build.require_unchanged(host)?;
    let mut claim = export_binding_digest(host.gateway_mode_binding())
        .map(|digest| export_new_claim(commit, digest, &new))?;
    claim.seal_id = commit_new_export_seal(host, &claim, &mut new, &admission.limits)?;
    let roots = export_roots(host)?;
    let appended = append_export_claim(host, commit, (&claim, &roots)).inspect(|_| {
        if first_volume {
            quota.count_export_claim(commit.principal_id, now);
        }
    });
    drop(quota);
    appended.map(|event| AdmittedExportV1 {
        export_id: event.id,
        claim,
    })
}

/// Check again, under the quota lock, what the pin step admitted: the quota
/// and the ceiling of a first volume, else the predecessor.
fn require_export_still_admitted(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    admission: &ExportAdmissionV1,
    quota: &mut ExportQuotaV1,
    now: Instant,
) -> ExportResult<()> {
    if commit.continue_from.is_some() {
        return export_series_of(host, commit).map(|_| ());
    }
    quota
        .check_export_quota(commit.principal_id, now, admission.limits.per_minute)
        .map_err(|retry_after| SubjectExportFailureV1::QuotaExceeded { retry_after })?;
    require_export_headroom(host, admission.limits.exports)
}

/// The claim of a finished build, before its seal.
fn export_new_claim(
    commit: &ExportCommitV1,
    mode_profile_digest: [u8; 32],
    new: &NewExportV1,
) -> ExportClaimV3 {
    ExportClaimV3 {
        principal_id: commit.principal_id,
        actor_entity_id: commit.actor,
        include: commit.include,
        consent_ref: commit.consent_ref,
        consent_digest: commit.consent_digest,
        mode_profile_digest,
        produced_under_epochs: new.build.produced_under_epochs(),
        timelines: export_claim_timelines(new.build.items(), new.build.members()),
        revisions: export_claim_revisions(new.build.items()),
        seal_id: None,
        series: new.export_series(),
    }
}

/// The Timelines of a claim: each with its head, whether it was readable at
/// creation and where its later parts start. `members` holds the parts of the
/// Timelines of `items`.
fn export_claim_timelines(
    items: &[ExportItemV1],
    members: &[BuiltExportMemberV1],
) -> Vec<ExportClaimTimelineV1> {
    let mut pinned: Vec<ExportClaimTimelineV1> = items
        .iter()
        .filter_map(|item| match *item {
            ExportItemV1::Timeline { id, local_head, .. } => {
                Some(export_claim_timeline(id, local_head, members))
            }
            ExportItemV1::Revision { .. } => None,
        })
        .collect();
    pinned.sort_by_key(|timeline| timeline.timeline_id);
    pinned
}

/// The claim entry of one Timeline, from its parts among `members`.
fn export_claim_timeline(
    id: TimelineId,
    local_head: u64,
    members: &[BuiltExportMemberV1],
) -> ExportClaimTimelineV1 {
    let mut parts = members.iter().filter_map(|member| match member.row.source {
        ExportDataSourceV1::Timeline(timeline, first)
        | ExportDataSourceV1::Ensemble(timeline, first) => {
            (timeline == id).then_some((first, member.row.content.is_some()))
        }
        ExportDataSourceV1::Revision(_) => None,
    });
    let available_at_creation = parts.next().is_some_and(|(_, available)| available);
    ExportClaimTimelineV1 {
        timeline_id: id,
        local_head,
        available_at_creation,
        later_parts: parts.map(|(first, _)| first).collect(),
    }
}

/// The revision pins of a claim, in key order.
fn export_claim_revisions(items: &[ExportItemV1]) -> Vec<ExportClaimRevisionV1> {
    items
        .iter()
        .filter_map(|item| match *item {
            ExportItemV1::Revision { key, available } => Some(ExportClaimRevisionV1 {
                key,
                available_at_creation: available,
            }),
            ExportItemV1::Timeline { .. } => None,
        })
        .collect()
}

/// Write the seal of the results `new` folded, if it folded any.
fn commit_new_export_seal(
    host: &mut ErasureExecutionHostV1,
    claim: &ExportClaimV3,
    new: &mut NewExportV1,
    limits: &ExportLimitsV1,
) -> ExportResult<Option<[u8; 16]>> {
    #[cfg(target_os = "linux")]
    {
        new.release
            .as_ref()
            .zip(new.folded.take())
            .map_or(Ok(None), |sealed| {
                commit_export_fold(host, claim, new.build.members(), sealed, limits)
            })
    }
    // Only Linux builds fold.
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (host, claim, new, limits);
        Ok(None)
    }
}

/// Which members of a claim a build makes.
#[derive(Clone, Copy)]
enum ExportChoiceV1 {
    All,
    /// The data member at this place in member order.
    One(u64),
}

/// The data members of `stored`'s claim: the parts of the pinned Timelines,
/// the pinned revisions, then the parts of the `ensemble` member.
fn export_claim_items(stored: &StoredExportV1) -> impl Iterator<Item = ExportItemV1> + '_ {
    let claim = &stored.claim;
    let parts = move |pinned: &ExportClaimTimelineV1, ensemble| {
        let (id, local_head) = (pinned.timeline_id, pinned.local_head);
        let available = pinned.available_at_creation;
        claim
            .parts_of(pinned)
            .into_iter()
            .map(move |(first, last)| ExportItemV1::Timeline {
                id,
                first,
                local_head,
                last: Some(last),
                ensemble,
                available,
            })
    };
    export_pinned_events(claim, &stored.roots)
        .flat_map(move |pinned| parts(pinned, false))
        .chain(claim.revisions.iter().map(|pinned| ExportItemV1::Revision {
            key: pinned.key,
            available: pinned.available_at_creation,
        }))
        .chain(
            export_pinned_root(claim, &stored.roots)
                .into_iter()
                .flat_map(move |pinned| parts(pinned, true)),
        )
}

/// The members `choice` names; one past the export is the internal-failure
/// arm, which the lookup refused before.
fn export_chosen_items(
    stored: &StoredExportV1,
    choice: ExportChoiceV1,
) -> ExportResult<Vec<ExportItemV1>> {
    let mut items = export_claim_items(stored);
    match choice {
        ExportChoiceV1::All => Ok(items.collect()),
        ExportChoiceV1::One(index) => items
            .nth(usize::try_from(index).unwrap_or(usize::MAX))
            .map(|item| vec![item])
            .ok_or(SubjectExportFailureV1::Internal),
    }
}

/// Pin the row of a claimed revision.
///
/// A row the store does not find is left out, because one unavailable at
/// creation is never read again. A member that needs it fails when it is built.
fn pin_claim_revision(
    host: &mut ErasureExecutionHostV1,
    pins: &mut ExportPinsV1,
    key: GatewayRevisionKeyV1,
) -> ExportResult<()> {
    match pins.pin_row(host, ExportRowIdV1::Revision(key)) {
        Err(SubjectExportFailureV1::Internal) => Ok(()),
        pinned => pinned,
    }
}

/// Pin the cut of `stored`'s claim for a build that starts at `started`.
/// Every row of the cut is pinned, whichever members are made.
fn pin_stored_export(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
    (choice, keep): (ExportChoiceV1, ExportKeepV1),
    (limits, started): (&ExportLimitsV1, Instant),
) -> ExportResult<ExportBuildV1> {
    let claim = &stored.claim;
    let mut pins = ExportPinsV1::new(claim.actor_entity_id);
    for pinned in &claim.timelines {
        pins.pin_timeline(host, pinned.timeline_id)?;
    }
    for pinned in &claim.revisions {
        pin_claim_revision(host, &mut pins, pinned.key)?;
    }
    if let Some(seal_id) = claim.seal_id {
        pins.pin_row(host, ExportRowIdV1::Seal(seal_id))?;
    }
    export_chosen_items(stored, choice).map(|items| {
        let plan = ExportPlanV1 {
            limits: *limits,
            actor: claim.actor_entity_id,
            started,
            keep,
            pins,
            items,
            admits: false,
        };
        ExportBuildV1::new(host, plan)
    })
}

/// The pin step of a page read: the claim, the cursor and the cut.
///
/// # Errors
/// [`SubjectExportFailureV1::NotFound`] for no claim or another caller's,
/// [`SubjectExportFailureV1::StaleCursor`] for a cursor of another
/// redaction generation, [`SubjectExportFailureV1::CursorOutOfRange`] for an
/// index past the export, the internal-failure arm and the store failures.
pub(crate) fn pin_export_page(
    host: &mut ErasureExecutionHostV1,
    read: &ExportPageReadV1,
    limits: &ExportLimitsV1,
    now: Instant,
) -> ExportResult<(StoredExportV1, ExportBuildV1)> {
    export_page_origin(host, read).and_then(|(stored, ..)| {
        let chosen = (ExportChoiceV1::All, ExportKeepV1::Nothing);
        pin_stored_export(host, &stored, chosen, (limits, now)).map(|build| (stored, build))
    })
}

/// The final step of a page read (section 8 steps 5 to 7).
///
/// # Errors
/// The retryable store failure when a pinned row changed, the cursor
/// refusals of the pin step, the internal-failure arm and the store failures.
pub(crate) fn finish_export_page(
    host: &mut ErasureExecutionHostV1,
    read: &ExportPageReadV1,
    stored: &StoredExportV1,
    mut build: ExportBuildV1,
) -> ExportResult<SubjectExportPageV1> {
    build.require_unchanged(host)?;
    let member_count = export_stored_member_count(stored);
    let (generation, start) = export_generation(host).and_then(|generation| {
        export_page_start(read.cursor, generation, member_count).map(|start| (generation, start))
    })?;
    let rebuilt = assemble_export(host, stored, build.take_members())?;
    export_page_series(host, stored).and_then(|series| {
        export_claim_binding(
            host.gateway_mode_binding(),
            stored.seq,
            stored.claim.mode_profile_digest,
        )
        .map(|mode| export_page(stored, (generation, start), &rebuilt, (mode, series)))
    })
}

/// The place of the volume in its series, with its successor when it has one.
fn export_page_series(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
) -> ExportResult<SubjectExportSeriesV1> {
    let series = stored.claim.series;
    let more = series.next.is_some();
    let next_export_id = if more {
        export_successor(host, stored.export_id)?
    } else {
        None
    };
    Ok(SubjectExportSeriesV1 {
        series_id: series.series_id.unwrap_or(stored.export_id),
        volume: series.volume,
        next_export_id,
        more,
    })
}

/// What a read of member `index` builds: every member for the manifest and
/// for `EXP1`, which is last in an export with a seal, else that member only.
fn export_member_choice(stored: &StoredExportV1, index: u64) -> (ExportChoiceV1, ExportKeepV1) {
    let all = (ExportChoiceV1::All, ExportKeepV1::Nothing);
    let records = stored.claim.seal_id.is_some() && index == export_member_count(&stored.claim);
    index
        .checked_sub(1)
        .filter(|_| !records)
        .map_or(all, |data| (ExportChoiceV1::One(data), ExportKeepV1::Bytes))
}

/// The pin step of a member read.
///
/// # Errors
/// As [`pin_export_page`], and the internal-failure arm for an index past the
/// export, which the lookup refused before.
pub(crate) fn pin_export_member(
    host: &mut ErasureExecutionHostV1,
    read: &ExportMemberReadV1,
    limits: &ExportLimitsV1,
    now: Instant,
) -> ExportResult<(StoredExportV1, ExportBuildV1)> {
    stored_subject_export(host, read.export_id, read.principal_id, read.actor).and_then(|stored| {
        let chosen = export_member_choice(&stored, read.index);
        pin_stored_export(host, &stored, chosen, (limits, now)).map(|build| (stored, build))
    })
}

/// The final step of a member read (section 9 step 6): the bytes of the
/// member `index` names.
///
/// # Errors
/// The retryable store failure when a pinned row changed,
/// [`SubjectExportFailureV1::MemberDeleted`] for a member whose evidence is
/// missing, [`SubjectExportFailureV1::NotFound`] for a hidden Timeline, the
/// internal-failure arm and the store failures.
pub(crate) fn finish_export_member(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
    index: u64,
    mut build: ExportBuildV1,
) -> ExportResult<Vec<u8>> {
    build.require_unchanged(host)?;
    let members = build.take_members();
    if let (ExportChoiceV1::One(_), _) = export_member_choice(stored, index) {
        return members
            .into_iter()
            .next()
            .ok_or(SubjectExportFailureV1::Internal)
            .and_then(export_served_bytes);
    }
    assemble_export(host, stored, members).and_then(|built| {
        if index == 0 {
            Ok(built.manifest_bytes)
        } else {
            built
                .records
                .map(|records| records.bytes)
                .ok_or(SubjectExportFailureV1::Internal)
        }
    })
}

/// The pin step of a Replay of the export `query` names.
///
/// # Errors
/// The failures of the lookup and of the pin.
pub(crate) fn pin_replay_export(
    host: &mut ErasureExecutionHostV1,
    query: ReplayExportQueryV1,
    (keep, limits): (ExportKeepV1, &ExportLimitsV1),
    now: Instant,
) -> ExportResult<(StoredExportV1, ExportBuildV1)> {
    stored_subject_export(host, query.export_id, query.principal_id, query.actor).and_then(
        |stored| {
            let chosen = (ExportChoiceV1::All, keep);
            pin_stored_export(host, &stored, chosen, (limits, now)).map(|build| (stored, build))
        },
    )
}

/// The export a finished Replay build rebuilt, after its row check. The build
/// stays, with what it holds.
///
/// # Errors
/// The retryable store failure when a pinned row changed, the
/// internal-failure arm and the store failures.
pub(crate) fn finish_replay_export(
    host: &mut ErasureExecutionHostV1,
    stored: StoredExportV1,
    build: &mut ExportBuildV1,
) -> ExportResult<ReplayExportV1> {
    build.require_unchanged(host)?;
    assemble_export(host, &stored, build.take_members())
        .map(|rebuilt| ReplayExportV1::new(stored, rebuilt))
}

/// The manifest of the rebuilt `members` of `stored`.
fn assemble_export(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
    members: Vec<BuiltExportMemberV1>,
) -> ExportResult<RebuiltExportV1> {
    let (produced_under, records) = export_manifest_inputs(host, stored, &members)?;
    let manifest = export_manifest(stored, produced_under, &members, records.as_ref());
    evaluate_export_manifest_v3(&manifest)
        .ok()
        .zip(encode_export_manifest_v3(&manifest).ok())
        .map(|(evaluation, manifest_bytes)| RebuiltExportV1 {
            members,
            produced_under: manifest.produced_under,
            manifest_bytes,
            evaluation,
            records,
        })
        .ok_or(SubjectExportFailureV1::Internal)
}

/// The consent reference of the export `read` names, when `read.index` is
/// one of its members (section 9 step 3).
///
/// # Errors
/// [`SubjectExportFailureV1::NotFound`] for no claim, another caller's
/// claim or an index past the export; the internal-failure arm and the store
/// failures.
pub(crate) fn lookup_subject_export_member(
    host: &mut ErasureExecutionHostV1,
    read: &ExportMemberReadV1,
) -> ExportResult<EventId> {
    stored_subject_export(host, read.export_id, read.principal_id, read.actor).and_then(|stored| {
        (read.index < export_stored_member_count(&stored))
            .then_some(stored.claim.consent_ref)
            .ok_or(SubjectExportFailureV1::NotFound)
    })
}

/// `page` with the signature of its manifest, when the serve holds the
/// export key.
///
/// # Errors
/// The errors of the signing.
pub(crate) fn sign_export_page(
    host: &mut ErasureExecutionHostV1,
    page: SubjectExportPageV1,
    signer: Option<&ExportSignerV1>,
) -> ExportResult<SubjectExportPageV1> {
    #[cfg(target_os = "linux")]
    {
        let mut page = page;
        signer
            .map(|signer| export_manifest_signature(host, signer, page.manifest.digest))
            .transpose()
            .map(|signature| {
                page.signature = signature;
                page
            })
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Only Linux builds hold the signing code.
        let _ = host;
        signer.map_or_else(|| Ok(page), |_| Err(SubjectExportFailureV1::Internal))
    }
}

/// The results roots that one export command works with.
fn export_roots(host: &mut ErasureExecutionHostV1) -> ExportResult<ResultsRootsV1> {
    ResultsRootsV1::of_host(host).map_err(SubjectExportFailureV1::from)
}

/// Whether the store records the `exports` Timeline.
fn export_timeline_recorded(host: &mut ErasureExecutionHostV1) -> ExportResult<bool> {
    export_records(host, subject_exports_timeline())
}

/// Whether the store records the Timeline `timeline`.
fn export_records(host: &mut ErasureExecutionHostV1, timeline: TimelineId) -> ExportResult<bool> {
    host.command_sender()
        .and_then(|mut commands| commands.records_timeline(timeline))
        .map_err(SubjectExportFailureV1::from)
}

fn is_export_claim(event: &Event) -> bool {
    [
        SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
        SUBJECT_EXPORT_VOLUME_EVENT_TYPE_V1,
    ]
    .contains(&event.event_type.as_str())
}

/// The `EXQ3` of a claim Event; one that does not decode to its own bytes
/// is the internal-failure arm.
fn export_claim_of(event: &Event, roots: &ResultsRootsV1) -> ExportResult<ExportClaimV3> {
    let is_root = |actor, timeline| roots.is_results_root(actor, timeline);
    decode_export_claim_v3(event.payload.as_slice(), &is_root)
        .ok()
        .ok_or(SubjectExportFailureV1::Internal)
}

/// The items of the volume that starts at `start`, at most one more than a
/// volume takes: what follows is the next volume's.
fn export_full_cut(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    (excluded, roots): (&ExportExcludedV1, &ResultsRootsV1),
    (start, limits): (Option<ExportPositionV1>, &ExportLimitsV1),
) -> ExportResult<ExportCutV1> {
    let excluded = excluded.export_excluded_timelines(commit.actor, roots);
    export_cut(host, commit, &excluded, (start, limits))
        .and_then(|cut| export_fill_cut(host, commit, (roots, cut), (start, limits)))
}

/// `cut` with the revisions and the results root that follow its Timelines in
/// the volume.
fn export_fill_cut(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    (roots, mut cut): (&ResultsRootsV1, ExportCutV1),
    (start, limits): (Option<ExportPositionV1>, &ExportLimitsV1),
) -> ExportResult<ExportCutV1> {
    let listed = limits.data_members.saturating_add(1);
    let room = listed.saturating_sub(cut.events.len());
    cut.revisions = export_revision_cut(host, commit, (start, room), limits)?;
    if room > cut.revisions.len() {
        cut.ensemble = export_ensemble_pin(host, commit, roots, start)?;
    }
    Ok(cut)
}

/// The keys of the actor's revisions from `start`, erased ones included, at
/// most `room`; none when revisions are not requested or `start` is past them.
fn export_revision_cut(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    (start, room): (Option<ExportPositionV1>, usize),
    limits: &ExportLimitsV1,
) -> ExportResult<Vec<GatewayRevisionKeyV1>> {
    let from = match start {
        Some(ExportPositionV1::Root(_)) => return Ok(Vec::new()),
        Some(ExportPositionV1::Revision(key)) => Some(key),
        _ => None,
    };
    if !commit.include.revisions {
        return Ok(Vec::new());
    }
    read_revisions(host, |port| {
        port.gateway_revisions_of_subject(commit.actor, GATEWAY_REVISION_ERASURE_MAX_V1)
            .map_err(export_revision_failure)
    })
    .map(|keys| {
        keys.into_iter()
            .filter(|key| from.is_none_or(|from| *key >= from))
            .take(room)
            .collect()
    })
    .map_err(|error| export_build_failure(error, limits))
}

/// The results root of the `ensemble` member, when it is requested: the one
/// `start` names, else the current one once the store records it. A named
/// root that is no longer current is listed unavailable.
fn export_ensemble_pin(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    roots: &ResultsRootsV1,
    start: Option<ExportPositionV1>,
) -> ExportResult<Option<ExportCutTimelineV1>> {
    if !commit.include.ensemble {
        return Ok(None);
    }
    let current = roots.current(commit.actor);
    let Some(ExportPositionV1::Root(named)) = start else {
        return export_records(host, current).and_then(|recorded| {
            recorded
                .then(|| export_root_entry(host, current))
                .transpose()
        });
    };
    export_named_root(host, current, named).map(Some)
}

/// The entry of the results root `named` continues, unavailable when it is no
/// longer `current`.
fn export_named_root(
    host: &mut ErasureExecutionHostV1,
    current: TimelineId,
    named: ExportPartPositionV1,
) -> ExportResult<ExportCutTimelineV1> {
    if named.timeline_id != current {
        return Ok(export_continued(
            export_unavailable_entry(named.timeline_id),
            named,
        ));
    }
    export_root_entry(host, current).map(|entry| export_continued(entry, named))
}

/// `entry` as the series continues it from `position`: from its first row and
/// to the head the series reads to.
fn export_continued(
    entry: ExportCutTimelineV1,
    position: ExportPartPositionV1,
) -> ExportCutTimelineV1 {
    if entry.id != position.timeline_id {
        return entry;
    }
    ExportCutTimelineV1 {
        first: position.first_local_seq,
        local_head: position.local_head.unwrap_or(entry.local_head),
        ..entry
    }
}

/// The cut entry of the recorded results root: unavailable when the fence
/// refuses it or the store hides it.
fn export_root_entry(
    host: &mut ErasureExecutionHostV1,
    root: TimelineId,
) -> ExportResult<ExportCutTimelineV1> {
    let found = host.read_fenced(|reads| reads.timeline(root));
    if is_frozen(&found) {
        return Ok(export_unavailable_entry(root));
    }
    found.map_err(SubjectExportFailureV1::from).map(|found| {
        found.map_or_else(
            || export_unavailable_entry(root),
            |timeline| export_available_entry(root, &timeline),
        )
    })
}

/// The cut entry of a Timeline that is not read.
const fn export_unavailable_entry(id: TimelineId) -> ExportCutTimelineV1 {
    ExportCutTimelineV1 {
        id,
        first: 1,
        local_head: 0,
        available: false,
    }
}

/// The cut entry of the readable Timeline `timeline`.
const fn export_available_entry(id: TimelineId, timeline: &Timeline) -> ExportCutTimelineV1 {
    ExportCutTimelineV1 {
        id,
        first: 1,
        local_head: timeline.head.as_u64(),
        available: true,
    }
}

/// The read totals and deadline of one build that starts at `now`.
fn export_budget(limits: &ExportLimitsV1, now: Instant) -> ExportReadBudgetV1 {
    ExportReadBudgetV1 {
        deadline: now + limits.build_budget,
        remaining_read_bytes: limits.read_bytes,
    }
}

/// The in-scope Timelines of `commit`'s actor from `start` with their heads, a
/// frozen or withheld one listed unavailable; none when events are not
/// requested or `start` is past them. Rooms are left out by name.
fn export_cut(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    excluded: &[TimelineId],
    (start, limits): (Option<ExportPositionV1>, &ExportLimitsV1),
) -> ExportResult<ExportCutV1> {
    if !export_lists_events(commit.include.events, start) {
        return Ok(ExportCutV1::default());
    }
    export_event_cut(host, commit, excluded, (export_start_part(start), limits))
}

/// Whether the volume that starts at `start` lists Timelines.
const fn export_lists_events(requested: bool, start: Option<ExportPositionV1>) -> bool {
    requested && matches!(start, None | Some(ExportPositionV1::Timeline(_)))
}

/// The part `start` continues the Timelines from, when it names one.
const fn export_start_part(start: Option<ExportPositionV1>) -> Option<ExportPartPositionV1> {
    match start {
        Some(ExportPositionV1::Timeline(part)) => Some(part),
        _ => None,
    }
}

/// The Timelines of a volume that lists some, from the part `from`.
fn export_event_cut(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    excluded: &[TimelineId],
    (from, limits): (Option<ExportPartPositionV1>, &ExportLimitsV1),
) -> ExportResult<ExportCutV1> {
    let (rows, left_out) = host.read_fenced(|reads| {
        room_timelines(reads).and_then(|rooms| {
            let left_out = [excluded, rooms.as_slice()].concat();
            let first = from.map(|part| part.timeline_id);
            reads
                .export_subject_timeline_scope(commit.actor, &left_out, first, limits.data_members)
                .map(|rows| (rows, left_out))
        })
    })?;
    let mut events = export_cut_entries(host, &rows)?;
    if let Some(part) = from {
        events = events
            .into_iter()
            .map(|entry| export_continued(entry, part))
            .collect();
    }
    Ok(ExportCutV1 {
        events,
        #[cfg(target_os = "linux")]
        left_out: left_out.into_iter().collect(),
        ..ExportCutV1::default()
    })
}

/// The cut entries of the scope `rows`.
fn export_cut_entries(
    host: &mut ErasureExecutionHostV1,
    rows: &[HostTimelineScopeRowV1],
) -> ExportResult<Vec<ExportCutTimelineV1>> {
    rows.iter()
        .map(|row| export_cut_timeline(host, row))
        .collect()
}

/// The cut entry of one scope row: a readable Timeline with its head, any
/// other listed unavailable without a read.
fn export_cut_timeline(
    host: &mut ErasureExecutionHostV1,
    row: &HostTimelineScopeRowV1,
) -> ExportResult<ExportCutTimelineV1> {
    if row.frozen || row.withheld {
        return Ok(export_unavailable_entry(row.id));
    }
    host.read_fenced(|reads| reads.timeline(row.id))
        .map_err(SubjectExportFailureV1::from)
        .and_then(|found| found.ok_or(SubjectExportFailureV1::Internal))
        .map(|timeline| export_available_entry(row.id, &timeline))
}

/// A count as an unsigned bound.
fn subject_export_bound(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// Add `member`'s bytes to the build's running total, then check the build's
/// deadline (P28 step 7.5). The bounds of a volume are checked before.
fn charge_export_member(
    total: &mut usize,
    member: BuiltExportMemberV1,
    budget: &ExportReadBudgetV1,
) -> BuildResult<BuiltExportMemberV1> {
    let size = member.row.content.map_or(0, |content| content.byte_size);
    *total = total.saturating_add(usize::try_from(size).unwrap_or(usize::MAX));
    export_deadline_check(budget.deadline, Instant::now()).map(|()| member)
}

/// The deadline check at instant `now`: the deadline itself has passed.
fn export_deadline_check(deadline: Instant, now: Instant) -> BuildResult<()> {
    (now < deadline)
        .then_some(())
        .ok_or(ExportBuildErrorV1::DeadlineExceeded)
}

/// A read error of the build: a host error stays one, and a store with fewer
/// Events than the pinned head, or more bytes than pinned rows have, is the
/// internal-failure arm.
const fn subject_export_read_error(error: ExportReadErrorV1) -> ExportBuildErrorV1 {
    match error {
        ExportReadErrorV1::Host(error) => ExportBuildErrorV1::Host(error),
        ExportReadErrorV1::Consent(refusal) => ExportBuildErrorV1::Consent(refusal),
        ExportReadErrorV1::Incomplete | ExportReadErrorV1::ReadBytesExceeded => {
            ExportBuildErrorV1::Internal
        }
        ExportReadErrorV1::DeadlineExceeded => ExportBuildErrorV1::DeadlineExceeded,
    }
}

/// A part without bytes: never read, for the reason `fact` names.
///
/// The build at creation uses the frozen fact for a hidden Timeline too,
/// because it keeps only that the member has no bytes; every read derives the
/// reason again.
const fn unread_export_member(
    source: ExportDataSourceV1,
    fact: SubjectExportMemberFactV1,
) -> BuiltExportMemberV1 {
    BuiltExportMemberV1 {
        row: ExportManifestRowV1 {
            source,
            fact,
            content: None,
        },
        bytes: None,
        unhashed: false,
        epoch: None,
        #[cfg(target_os = "linux")]
        read: None,
    }
}

/// The disclosed form of a counterfactual record Event, `None` for an Event
/// of any other type.
///
/// # Errors
/// [`SubjectExportErrorV1::Corrupt`] for a record that does not decode.
fn export_disclosed_record(event: &Event) -> Result<Option<Vec<u8>>, SubjectExportErrorV1> {
    #[cfg(target_os = "linux")]
    {
        let payload = event.payload.as_slice();
        match event.event_type.as_str() {
            CONTENT_EVENT_TYPE => export_disclosed_content(payload)
                .or_else(|_| export_disclosed_replay_content(payload))
                .map(Some),
            RESULT_EVENT_TYPE => MemberResultV1::from_payload(payload)
                .map(|result| result.disclosed_bytes())
                .or_else(|_| export_disclosed_replay_result(payload))
                .map(Some),
            other => export_disclosed_ensemble_result(other, payload),
        }
    }
    // No record is disclosed without the executor's record types.
    #[cfg(not(target_os = "linux"))]
    {
        let _ = event;
        Ok(None)
    }
}

/// The disclosed form of a Fork or Ensemble request content record.
#[cfg(target_os = "linux")]
fn export_disclosed_content(payload: &[u8]) -> Result<Vec<u8>, SubjectExportErrorV1> {
    ForkContentV1::from_payload(payload)
        .map(|content| content.disclosed_bytes())
        .or_else(|_| {
            EnsembleContentV1::from_payload(payload).map(|content| content.disclosed_bytes())
        })
        .map_err(|_| SubjectExportErrorV1::Corrupt)
}

/// A Replay request content record, which is disclosed as it is stored.
#[cfg(target_os = "linux")]
fn export_disclosed_replay_content(payload: &[u8]) -> Result<Vec<u8>, SubjectExportErrorV1> {
    ReplayContentV1::from_payload(payload)
        .map(|_| payload.to_vec())
        .map_err(|_| SubjectExportErrorV1::Corrupt)
}

/// A Replay result record, which is disclosed as it is stored.
#[cfg(target_os = "linux")]
fn export_disclosed_replay_result(payload: &[u8]) -> Result<Vec<u8>, SubjectExportErrorV1> {
    ReplayResultRecordV1::from_payload(payload)
        .map(|_| payload.to_vec())
        .map_err(|_| SubjectExportErrorV1::Corrupt)
}

/// An Ensemble result record without its members' result digests, `None` for
/// an Event of any other type.
#[cfg(target_os = "linux")]
fn export_disclosed_ensemble_result(
    event_type: &str,
    payload: &[u8],
) -> Result<Option<Vec<u8>>, SubjectExportErrorV1> {
    (event_type == ENSEMBLE_RESULT_EVENT_TYPE)
        .then(|| {
            EnsembleResultRecordV1::from_payload(payload)
                .map(|record| record.disclosed_bytes())
                .map_err(|_| SubjectExportErrorV1::Corrupt)
        })
        .transpose()
}

/// The fact of a readable Timeline member, by whether it withholds a row.
const fn export_readable_fact(withheld: bool) -> SubjectExportMemberFactV1 {
    if withheld {
        SubjectExportMemberFactV1::TimelineWithheld
    } else {
        SubjectExportMemberFactV1::TimelineReadable
    }
}

/// A built member with its bytes and their content address (P12).
fn export_built_member(
    source: ExportDataSourceV1,
    fact: SubjectExportMemberFactV1,
    bytes: Vec<u8>,
    epoch: Option<NonZeroU64>,
) -> BuiltExportMemberV1 {
    BuiltExportMemberV1 {
        row: ExportManifestRowV1 {
            source,
            fact,
            content: Some(ExportMemberContentV1 {
                digest: export_member_digest_v1(&bytes),
                byte_size: subject_export_bound(bytes.len()),
            }),
        },
        bytes: Some(Zeroizing::new(bytes)),
        unhashed: false,
        epoch,
        #[cfg(target_os = "linux")]
        read: None,
    }
}

/// A failure of the binding port: an unbound or rebound store makes the
/// command's binding stale and any other failure leaves the mode
/// unavailable. Both are the retryable `503` (ADR-142 section 7 step 10):
/// [`CoreError::ModeBindingStale`] and
/// [`CoreError::ErasureContainmentUnavailable`] are the two `Store` errors
/// the HTTP mapping answers `503`.
const fn export_binding_failure(error: GatewayModeBindingErrorV1) -> SubjectExportFailureV1 {
    SubjectExportFailureV1::Store(match error {
        GatewayModeBindingErrorV1::Unbound | GatewayModeBindingErrorV1::Mismatch => {
            CoreError::ModeBindingStale
        }
        _ => CoreError::ErasureContainmentUnavailable,
    })
}

/// The GMP1 digest of the store's current binding (`EXQ1` field 7); an
/// unbound store has no binding to commit under, a stale one.
fn export_binding_digest(binding: &dyn GatewayModeBindingPortV1) -> ExportResult<[u8; 32]> {
    binding
        .load_mode_binding()
        .map_err(export_binding_failure)
        .and_then(|record| {
            record
                .map(|record| record.profile().profile_digest())
                .ok_or(SubjectExportFailureV1::Store(CoreError::ModeBindingStale))
        })
}

/// The pinned results root of `claim`, its `ensemble` member: the one of the
/// epoch that was current when the claim was made.
fn export_pinned_root<'a>(
    claim: &'a ExportClaimV3,
    roots: &ResultsRootsV1,
) -> Option<&'a ExportClaimTimelineV1> {
    claim
        .timelines
        .iter()
        .find(|pinned| roots.is_results_root(claim.actor_entity_id, pinned.timeline_id))
}

/// The pinned Timelines of the `events` members of `claim`, in member order.
fn export_pinned_events<'a>(
    claim: &'a ExportClaimV3,
    roots: &'a ResultsRootsV1,
) -> impl Iterator<Item = &'a ExportClaimTimelineV1> {
    claim
        .timelines
        .iter()
        .filter(|pinned| !roots.is_results_root(claim.actor_entity_id, pinned.timeline_id))
}

/// Whether each data member of `claim` was available at creation, in member
/// order.
fn export_availability<'a>(
    claim: &'a ExportClaimV3,
    roots: &'a ResultsRootsV1,
) -> impl Iterator<Item = bool> + 'a {
    let parts = |pinned: &ExportClaimTimelineV1| {
        std::iter::repeat_n(pinned.available_at_creation, 1 + pinned.later_parts.len())
    };
    export_pinned_events(claim, roots)
        .flat_map(parts)
        .chain(
            claim
                .revisions
                .iter()
                .map(|pinned| pinned.available_at_creation),
        )
        .chain(export_pinned_root(claim, roots).into_iter().flat_map(parts))
}

/// A build refusal as its request answers it (P30, P32): a passed deadline is
/// the retryable time-bound answer.
fn export_build_failure(
    error: ExportBuildErrorV1,
    limits: &ExportLimitsV1,
) -> SubjectExportFailureV1 {
    match error {
        ExportBuildErrorV1::Host(error) => error.into(),
        ExportBuildErrorV1::Consent(refusal) => {
            SubjectExportFailureV1::Store(CoreError::ConsentAuthority(refusal))
        }
        ExportBuildErrorV1::Internal => SubjectExportFailureV1::Internal,
        ExportBuildErrorV1::Binding(error) => export_binding_failure(error),
        ExportBuildErrorV1::DeadlineExceeded | ExportBuildErrorV1::Changed => {
            SubjectExportFailureV1::Gateway(GatewayError::EventReadTimeExceeded {
                maximum_micros: limits.export_budget_micros(),
            })
        }
    }
}

/// Open the `exports` Timeline, unless the store records it (P21), and
/// append the claim; a follow-on names its predecessor in its correlation.
fn append_export_claim(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    (claim, roots): (&ExportClaimV3, &ResultsRootsV1),
) -> ExportResult<Event> {
    let is_root = |actor, timeline| roots.is_results_root(actor, timeline);
    encode_export_claim_v3(claim, &is_root)
        .ok()
        .ok_or(SubjectExportFailureV1::Internal)
        .and_then(|payload| {
            export_timeline_recorded(host)
                .and_then(|recorded| open_subject_exports_timeline(host, recorded))
                .map(|()| payload)
        })
        .and_then(|payload| {
            let draft = export_claim_draft(commit, payload);
            host.command_sender()
                .and_then(|mut commands| {
                    commands.append(subject_exports_timeline(), std::slice::from_ref(&draft))
                })
                .map_err(SubjectExportFailureV1::from)
        })
        .and_then(first_appended_export_event)
}

fn export_claim_draft(commit: &ExportCommitV1, payload: Vec<u8>) -> EventDraft {
    let event_type = if commit.continue_from.is_some() {
        SUBJECT_EXPORT_VOLUME_EVENT_TYPE_V1
    } else {
        SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1
    };
    let mut draft = EventDraft::new(
        export_claim_entity_v1(&commit.claim_key),
        Kind::new(event_type),
        CanonicalBytes::from_vec(payload),
    );
    draft.correlation_id = commit.continue_from.map(export_successor_correlation_v1);
    draft
}

/// The one Event an append of one draft answers; any other count is the
/// internal-failure arm.
fn first_appended_export_event(appended: Vec<Event>) -> ExportResult<Event> {
    appended
        .into_iter()
        .next()
        .ok_or(SubjectExportFailureV1::Internal)
}

/// Open the `exports` Timeline by its identity when the store does not
/// record it. Every host error is a store failure (P21).
fn open_subject_exports_timeline(
    host: &mut ErasureExecutionHostV1,
    recorded: bool,
) -> ExportResult<()> {
    if recorded {
        return Ok(());
    }
    host.command_sender()
        .and_then(|mut commands| {
            commands.open_root_timeline(subject_exports_timeline(), SUBJECT_EXPORTS_TIMELINE_NAME)
        })
        .map(drop)
        .map_err(SubjectExportFailureV1::from)
}

/// The claim `export_id` names, when it is a claim of `principal_id` acting
/// as `actor` (P34 step 5). A store that does not record the `exports`
/// Timeline, no Event, a non-claim Event and another caller's claim are
/// all [`SubjectExportFailureV1::NotFound`], so a read never enumerates.
fn stored_subject_export(
    host: &mut ErasureExecutionHostV1,
    export_id: EventId,
    principal_id: [u8; 16],
    actor: EntityId,
) -> ExportResult<StoredExportV1> {
    export_timeline_recorded(host)
        .and_then(|recorded| {
            recorded
                .then_some(())
                .ok_or(SubjectExportFailureV1::NotFound)
        })
        .and_then(|()| {
            host.read_fenced(|reads| reads.event_by_id(subject_exports_timeline(), export_id))
                .map_err(SubjectExportFailureV1::from)
        })
        .and_then(|event| {
            event
                .filter(is_export_claim)
                .ok_or(SubjectExportFailureV1::NotFound)
        })
        .and_then(|event| export_roots(host).map(|roots| (event, roots)))
        .and_then(|(event, roots)| {
            export_claim_of(&event, &roots).map(|claim| StoredExportV1 {
                export_id: event.id,
                seq: event.seq,
                claim,
                payload: event.payload.as_slice().to_vec(),
                roots,
            })
        })
        .and_then(|stored| {
            (stored.claim.principal_id == principal_id && stored.claim.actor_entity_id == actor)
                .then_some(stored)
                .ok_or(SubjectExportFailureV1::NotFound)
        })
}

/// The members of a claim: the manifest and its pinned data members.
fn export_member_count(claim: &ExportClaimV3) -> u64 {
    subject_export_bound(1 + claim.data_member_count())
}

/// The members of a stored export: those of its claim, and `EXP1` when it
/// has a seal.
fn export_stored_member_count(stored: &StoredExportV1) -> u64 {
    export_member_count(&stored.claim) + u64::from(stored.claim.seal_id.is_some())
}

/// The claim of a page read, the store's redaction generation and the
/// first index of the page (P34 steps 5 and 6, P36).
fn export_page_origin(
    host: &mut ErasureExecutionHostV1,
    read: &ExportPageReadV1,
) -> ExportResult<(StoredExportV1, u64, u64)> {
    let stored = stored_subject_export(host, read.export_id, read.principal_id, read.actor)?;
    let member_count = export_stored_member_count(&stored);
    export_generation(host).and_then(|generation| {
        export_page_start(read.cursor, generation, member_count)
            .map(|start| (stored, generation, start))
    })
}

/// The redaction generation of the read sender's store.
fn sender_generation(reads: &mut ErasureReadSenderV1<'_>) -> Result<u64, ErasureHostErrorV1> {
    reads.export_redaction_generation()
}

/// The store's redaction generation.
fn export_generation(host: &mut ErasureExecutionHostV1) -> ExportResult<u64> {
    host.read_fenced(sender_generation)
        .map_err(SubjectExportFailureV1::from)
}

/// The first index of a page: 0 without a cursor; a cursor of another
/// redaction generation is stale, one past the export out of range (D8, P36).
const fn export_page_start(
    cursor: Option<SubjectExportCursorV1>,
    generation: u64,
    member_count: u64,
) -> ExportResult<u64> {
    match cursor {
        None => Ok(0),
        Some(cursor) => export_cursor_index(cursor, generation, member_count),
    }
}

/// The index `cursor` continues from, when it is of `generation` and inside
/// the `member_count` members.
const fn export_cursor_index(
    cursor: SubjectExportCursorV1,
    generation: u64,
    member_count: u64,
) -> ExportResult<u64> {
    if cursor.generation != generation {
        Err(SubjectExportFailureV1::StaleCursor)
    } else if cursor.next_index >= member_count {
        Err(SubjectExportFailureV1::CursorOutOfRange)
    } else {
        Ok(cursor.next_index)
    }
}

/// The bindings the export was produced under and, on Linux, its records.
fn export_manifest_inputs(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
    members: &[BuiltExportMemberV1],
) -> ExportResult<(
    Vec<GatewayModeBindingRecordV1>,
    Option<ExportBuiltRecordsV1>,
)> {
    let produced_under = export_produced_under(
        host.gateway_mode_binding(),
        &stored.claim.produced_under_epochs,
    )?;
    #[cfg(target_os = "linux")]
    let records = export_built_records(host, stored, members)?;
    #[cfg(not(target_os = "linux"))]
    let records = {
        let _ = members;
        None::<ExportBuiltRecordsV1>
    };
    Ok((produced_under, records))
}

/// The `EXM3` of the rebuilt `members` and, in a volume with a seal, of its
/// `EXP1` member.
fn export_manifest(
    stored: &StoredExportV1,
    produced_under: Vec<GatewayModeBindingRecordV1>,
    members: &[BuiltExportMemberV1],
    records: Option<&ExportBuiltRecordsV1>,
) -> ExportManifestV3 {
    let series = stored.claim.series;
    ExportManifestV3 {
        export_id: stored.export_id,
        principal_id: stored.claim.principal_id,
        actor_entity_id: stored.claim.actor_entity_id,
        include: stored.claim.include,
        produced_under,
        series: ExportSeriesV1 {
            series_id: Some(series.series_id.unwrap_or(stored.export_id)),
            ..series
        },
        members: members
            .iter()
            .map(|member| ExportManifestMemberV3 {
                row: member.row,
                record_digest: export_member_record_digest(records, member.row.source),
            })
            .collect(),
        replay_records: records.map(export_records_content),
    }
}

/// The digest of the `ReproManifestV1` that `EXP1` holds for `source`.
fn export_member_record_digest(
    records: Option<&ExportBuiltRecordsV1>,
    source: ExportDataSourceV1,
) -> Option<[u8; 32]> {
    records
        .into_iter()
        .flat_map(|built| &built.records.entries)
        .find(|entry| {
            matches!(source, ExportDataSourceV1::Timeline(id, _) if id == entry.timeline_id)
        })
        .map(|entry| export_record_digest_v1(&entry.manifest))
}

/// The content address and size of the `EXP1` member.
fn export_records_content(records: &ExportBuiltRecordsV1) -> ExportMemberContentV1 {
    ExportMemberContentV1 {
        digest: export_member_digest_v1(&records.bytes),
        byte_size: subject_export_bound(records.bytes.len()),
    }
}

/// Run `read` on one revision port of `host`.
fn read_revisions<T>(
    host: &mut ErasureExecutionHostV1,
    read: impl FnOnce(&dyn GatewayRevisionPortV1) -> BuildResult<T>,
) -> BuildResult<T> {
    host.command_sender()
        .and_then(|mut commands| commands.with_gateway_revisions(|port| read(port)))
        .map_err(ExportBuildErrorV1::Host)
        .and_then(std::convert::identity)
}

/// The member of a loaded revision: its stored content must be canonical
/// for its family, and its bytes are the `EXR1` record of its state.
fn built_revision_member(
    actor: EntityId,
    member: &ExportRevisionMemberV1,
) -> BuildResult<BuiltExportMemberV1> {
    let fact = if member.present.is_some() {
        SubjectExportMemberFactV1::RevisionPresent
    } else {
        SubjectExportMemberFactV1::RevisionErased
    };
    let epoch = member
        .present
        .as_ref()
        .map(|present| present.mode.binding_epoch());
    revision_content_is_canonical(member)
        .then_some(())
        .and_then(|()| encode_export_revision_member_v1(member, actor).ok())
        .ok_or(ExportBuildErrorV1::Internal)
        .map(|bytes| {
            export_built_member(ExportDataSourceV1::Revision(member.key), fact, bytes, epoch)
        })
}

/// Whether the stored content of `member`, if it has any, is canonical for
/// its family.
fn revision_content_is_canonical(member: &ExportRevisionMemberV1) -> bool {
    member.present.as_ref().is_none_or(|present| {
        crate::revision::is_canonical_content(member.key.kind(), &present.content)
    })
}

/// The stored state of the revision `key`.
fn load_export_revision(
    port: &dyn GatewayRevisionPortV1,
    key: GatewayRevisionKeyV1,
) -> BuildResult<ExportRevisionMemberV1> {
    port.load_gateway_revision(key)
        .map_err(export_revision_failure)
        .and_then(|loaded| {
            loaded
                .map(|state| ExportRevisionMemberV1::from(&state))
                .ok_or(ExportBuildErrorV1::Internal)
        })
}

/// A failure of the revision store: a malformed stored record is the
/// internal-failure arm, any other failure the retryable `503` of a host
/// that cannot read.
fn export_revision_failure(error: GatewayRevisionErrorV1) -> ExportBuildErrorV1 {
    Some(error)
        .filter(|failure| matches!(failure, GatewayRevisionErrorV1::InvalidRecord))
        .map_or(
            ExportBuildErrorV1::Host(ErasureHostErrorV1::RecoveryUnavailable),
            |_| ExportBuildErrorV1::Internal,
        )
}

/// The read bytes of one revision: its stored content and a 64-byte overhead.
fn export_revision_cost(member: &ExportRevisionMemberV1) -> u64 {
    member
        .present
        .as_ref()
        .map_or(0, |present| subject_export_bound(present.content.len()))
        .saturating_add(EXPORT_READ_EVENT_OVERHEAD_V1)
}

/// The bytes of a built member; one without bytes is refused by why.
fn export_served_bytes(member: BuiltExportMemberV1) -> ExportResult<Vec<u8>> {
    let refusal = export_no_bytes_refusal(member.row.fact);
    member
        .bytes
        .map(|mut bytes| std::mem::take(&mut *bytes))
        .ok_or(refusal)
}

/// A hidden Timeline answers as the served reads answer it; any other member
/// without bytes is erased or frozen.
const fn export_no_bytes_refusal(fact: SubjectExportMemberFactV1) -> SubjectExportFailureV1 {
    match fact {
        SubjectExportMemberFactV1::TimelineHidden => SubjectExportFailureV1::NotFound,
        _ => SubjectExportFailureV1::MemberDeleted,
    }
}

/// Resolve each stored epoch through the binding history (section 6).
fn export_produced_under(
    binding: &dyn GatewayModeBindingPortV1,
    epochs: &[NonZeroU64],
) -> ExportResult<Vec<GatewayModeBindingRecordV1>> {
    binding
        .load_mode_binding_history()
        .map_err(export_binding_failure)
        .and_then(|history| {
            epochs
                .iter()
                .map(|epoch| export_binding_of_epoch(&history, *epoch))
                .collect::<Option<Vec<_>>>()
                .ok_or(SubjectExportFailureV1::Internal)
        })
}

fn export_binding_of_epoch(
    history: &[GatewayModeBindingHistoryEntryV1],
    epoch: NonZeroU64,
) -> Option<GatewayModeBindingRecordV1> {
    history
        .iter()
        .find(|entry| entry.record().binding_epoch() == epoch)
        .map(|entry| entry.record().clone())
}

/// The binding the commit evidence of the claim at `seq` records; its digest
/// must be the claim's field 7, `mode_profile_digest` (P35, the fourth cause
/// of P32).
fn export_claim_binding(
    binding: &dyn GatewayModeBindingPortV1,
    seq: Seq,
    mode_profile_digest: [u8; 32],
) -> ExportResult<GatewayModeBindingRecordV1> {
    binding
        .load_commit_epoch(subject_exports_timeline(), seq)
        .and_then(|epoch| {
            binding
                .load_mode_binding_history()
                .map(|history| epoch.and_then(|epoch| export_binding_of_epoch(&history, epoch)))
        })
        .map_err(export_binding_failure)
        .and_then(|record| {
            record
                .filter(|record| record.profile().profile_digest() == mode_profile_digest)
                .ok_or(SubjectExportFailureV1::Internal)
        })
}

/// Every member item of a rebuilt export, in member order (P14, P35).
fn export_member_items(
    export_id: EventId,
    rebuilt: &RebuiltExportV1,
) -> Vec<SubjectExportMemberItemV1> {
    let manifest = SubjectExportMemberItemV1 {
        index: 0,
        class: SubjectExportClassV1::ReproManifest,
        member_ref: export_manifest_ref_v1(export_id),
        content: Some(export_manifest_content(&rebuilt.manifest_bytes)),
        state: ArtifactRedactionStateV1::None,
        replay_claim: rebuilt.evaluation.replay_claim,
        hidden: false,
    };
    let data = (1..)
        .zip(rebuilt.members.iter().zip(&rebuilt.evaluation.members))
        .map(|(index, (member, evaluated))| SubjectExportMemberItemV1 {
            index,
            class: export_source_class_v1(member.row.source),
            member_ref: export_member_ref_v1(member.row.source),
            content: member.row.content,
            state: evaluated.state,
            replay_claim: evaluated.replay_claim,
            hidden: member.row.fact == SubjectExportMemberFactV1::TimelineHidden,
        });
    std::iter::once(manifest)
        .chain(data)
        .chain(export_records_item(export_id, rebuilt))
        .collect()
}

/// The item of the `EXP1` member, behind every data member.
fn export_records_item(
    export_id: EventId,
    rebuilt: &RebuiltExportV1,
) -> Option<SubjectExportMemberItemV1> {
    let data = rebuilt.members.len();
    rebuilt
        .records
        .as_ref()
        .zip(rebuilt.evaluation.members.get(data))
        .map(|(records, evaluated)| SubjectExportMemberItemV1 {
            index: subject_export_bound(data + 1),
            class: SubjectExportClassV1::ReproManifest,
            member_ref: export_replay_records_ref_v1(export_id),
            content: Some(export_records_content(records)),
            state: evaluated.state,
            replay_claim: evaluated.replay_claim,
            hidden: false,
        })
}

/// The content address and size of one `EXM3` (P12).
fn export_manifest_content(manifest_bytes: &[u8]) -> ExportMemberContentV1 {
    ExportMemberContentV1 {
        digest: export_manifest_digest_v3(manifest_bytes),
        byte_size: subject_export_bound(manifest_bytes.len()),
    }
}

/// The items of one page from `start`: at most 100, and the page stops
/// before its 65th withheld entry (P35, P45).
fn export_page_members(
    items: Vec<SubjectExportMemberItemV1>,
    start: u64,
) -> Vec<SubjectExportMemberItemV1> {
    let mut withheld = 0;
    items
        .into_iter()
        .skip(usize::try_from(start).unwrap_or(usize::MAX))
        .take(EXPORT_PAGE_ITEMS)
        .take_while(|item| {
            withheld += usize::from(item.content.is_none());
            withheld <= EXPORT_WITHHELD_MEMBERS
        })
        .collect()
}

/// One page of a rebuilt export (P35).
fn export_page(
    stored: &StoredExportV1,
    (generation, start): (u64, u64),
    rebuilt: &RebuiltExportV1,
    (mode_profile, series): (GatewayModeBindingRecordV1, SubjectExportSeriesV1),
) -> SubjectExportPageV1 {
    let member_count = export_stored_member_count(stored);
    let members = export_page_members(export_member_items(stored.export_id, rebuilt), start);
    let next_index = start + subject_export_bound(members.len());
    let availability: Vec<(bool, SubjectExportMemberFactV1)> =
        export_availability(&stored.claim, &stored.roots)
            .zip(rebuilt.members.iter().map(|member| member.row.fact))
            .collect();
    let manifest = export_manifest_content(&rebuilt.manifest_bytes);
    let provenance_digest = subject_export_provenance_digest_v1(&ExportProvenanceInputV1 {
        principal_id: stored.claim.principal_id,
        actor_entity_id: stored.claim.actor_entity_id,
        export_id: stored.export_id,
        claim_payload: &stored.payload,
        manifest_digest: manifest.digest,
        mode: &mode_profile,
    });
    SubjectExportPageV1 {
        export_id: stored.export_id,
        claim: stored.claim.clone(),
        series,
        generation,
        mode_profile,
        provenance_digest,
        manifest,
        replay_claim: rebuilt.evaluation.replay_claim,
        lifecycle: export_lifecycle_v1(&availability),
        produced_under: rebuilt.produced_under.clone(),
        member_count,
        members,
        next: (next_index < member_count).then_some(SubjectExportCursorV1 {
            generation,
            next_index,
        }),
        signature: None,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod drivers;

// Public so the Gateway-level tests share its fixtures, as
// `executor::decision_preview::tests` is.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;

#[cfg(all(test, target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod consent_tests;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod step_tests;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod series_tests;
