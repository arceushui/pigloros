//! The Subject Export store commands (ADR-142, Redmine #1402, slice S2).
//!
//! Every export is one `export.request.v1` claim Event on one root Timeline
//! the host owns, `exports`. It is always found by its derived identity,
//! never by its name, and opened (`open_root_timeline`) only when the first
//! claim commits (ADR-142 P21). The claim's ID is the export ID (P26) and its
//! entity is derived from the claim key (P24). The host has no entity index,
//! so an admission scans the Timeline once, at most `exports_per_store`
//! Events; a read finds its claim with one `event_by_id` lookup.
//!
//! Each `pub(crate)` function runs inside one store command on the store
//! worker, so a lookup and the append it guards are one serialized step:
//!
//! - `lookup_subject_export` finds the claim of a key (section 7 step 5);
//! - `commit_subject_export` re-runs the lookup, checks the per-minute quota
//!   and the ceiling, pins the cut, builds every member under the `Export`
//!   fence within the build's own byte totals and deadline, aggregates the
//!   produced-under epochs, opens the Timeline and appends the claim (step 7);
//! - `read_subject_export_page` rebuilds the members of the pinned cut and
//!   answers one page of them (section 8);
//! - `lookup_subject_export_member` and `build_subject_export_member` find
//!   a member by its index and build it alone, or the whole manifest for
//!   index 0 (section 9).
//!
//! The counterfactual Timelines are no `events` members. When a request
//! includes `ensemble`, the actor's results root is the last member, an
//! `EXC1` record that discloses its request and result records.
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
    store::{EventReadBounds, SeqRange},
    subject_exports_timeline, ArtifactRedactionStateV1, CanonicalBytes, ConsentAuthorityErrorV1,
    CoreError, EntityId, ErasureHostErrorV1, Event, EventDraft, EventId, GatewayModeBindingErrorV1,
    GatewayModeBindingHistoryEntryV1, GatewayModeBindingPortV1, GatewayModeBindingRecordV1,
    GatewayRevisionErrorV1, GatewayRevisionKeyV1, GatewayRevisionPortV1, HostTimelineScopeRowV1,
    Kind, Seq, Timeline, TimelineId, TimelineMeta,
};
use pos_runtime::{
    decode_export_claim_v2, encode_export_claim_v2, encode_export_ensemble_member_v1,
    encode_export_events_member_v1, encode_export_manifest_v2, encode_export_revision_member_v1,
    evaluate_export_manifest_v2, export_claim_entity_v1, export_ensemble_rows_v1,
    export_event_rows_v1, export_lifecycle_v1, export_manifest_digest_v2, export_manifest_ref_v1,
    export_member_digest_v1, export_member_ref_v1, export_record_digest_v1,
    export_replay_records_ref_v1, export_source_class_v1, subject_export_provenance_digest_v1,
    subject_export_request_digest_v1, ErasureExecutionHostV1, ErasureReadSenderV1,
    ExportClaimRevisionV1, ExportClaimTimelineV1, ExportClaimV1, ExportClaimV2, ExportDataSourceV1,
    ExportEnsembleMemberV1, ExportEnsembleRowV1, ExportEvaluationV1, ExportEventRowV1,
    ExportEventsMemberV1, ExportForkPointV1, ExportIncludeV1, ExportManifestMemberV2,
    ExportManifestRowV1, ExportManifestV2, ExportMemberContentV1, ExportProvenanceInputV1,
    ExportReadBudgetV1, ExportReadErrorV1, ExportReplayRecordsV1, ExportReplayReleaseV1,
    ExportRevisionMemberV1, ExportTimelineReadV1, SubjectExportClassV1, SubjectExportErrorV1,
    SubjectExportMemberFactV1, EXPORT_READ_EVENT_OVERHEAD_V1, EXPORT_REPLAY_TIME_LIMIT_V1,
    MAX_EXPORT_BYTES_V1, MAX_EXPORT_CLAIM_BYTES_V1, MAX_EXPORT_DATA_MEMBERS_V1,
    MAX_EXPORT_MODE_PROFILES_V1, MAX_EXPORT_READ_BYTES_V1, MAX_EXPORT_REPLAY_READ_BYTES_V1,
    MAX_EXPORT_REPLAY_RECORDS_BYTES_V1, SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
};
use tokio::sync::oneshot;

use crate::{
    export_signer::ExportSignerV1,
    host_timelines::ResultsRootsV1,
    subject_export::{
        SubjectExportCursorV1, SubjectExportFailureV1, SubjectExportMemberItemV1,
        SubjectExportPageV1, SUBJECT_EXPORTS_TIMELINE_NAME,
    },
    GatewayError,
};

/// Throwaway timers of the export measurement.
pub(crate) mod probe {
    use std::sync::atomic::AtomicU64;

    pub(crate) use pos_store::measure_probe::timed;

    pub(crate) static SCAN: AtomicU64 = AtomicU64::new(0);
    pub(crate) static PINS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static READ: AtomicU64 = AtomicU64::new(0);
    pub(crate) static MEMBER: AtomicU64 = AtomicU64::new(0);
    pub(crate) static EPOCH: AtomicU64 = AtomicU64::new(0);
    pub(crate) static SEAL: AtomicU64 = AtomicU64::new(0);
    pub(crate) static APPEND: AtomicU64 = AtomicU64::new(0);
    pub(crate) static RECORDS: AtomicU64 = AtomicU64::new(0);
    pub(crate) static MANIFEST: AtomicU64 = AtomicU64::new(0);
}

#[cfg(all(test, target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod measure;

#[cfg(target_os = "linux")]
pub mod replay;
#[cfg(target_os = "linux")]
use replay::{export_built_records, export_manifest_signature, seal_new_export};
#[cfg(target_os = "linux")]
pub mod replayed;
#[cfg(target_os = "linux")]
pub(crate) use replay::{export_manifest_signed, world_reducers};
#[cfg(target_os = "linux")]
pub(crate) use replayed::{
    is_erased_history, rebuild_replay_export, replay_export_claim, ReplayExportQueryV1,
    ReplayExportRecordV1, ReplayExportV1, ReplayHistoryV1,
};

use super::consent_read::{core_error, is_frozen, FencedReadErrorV1};
#[cfg(target_os = "linux")]
use super::counterfactual::{
    claim_records::RESULT_EVENT_TYPE,
    commit::CONTENT_EVENT_TYPE,
    records::{
        replay::{ReplayContentV1, ReplayResultRecordV1},
        EnsembleContentV1, ForkContentV1, MemberResultV1,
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

/// The total bytes one scan of the `exports` Timeline reads (P23): at most
/// 1,024 claims of at most 32 KiB.
const SCAN_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// The fixed per-minute quota window (P33).
const EXPORT_QUOTA_WINDOW: Duration = Duration::from_mins(1);
/// The most members one page lists (`page_items`).
const EXPORT_PAGE_ITEMS: usize = 100;
/// The most withheld entries one page carries (`withheld_members`, P45).
const EXPORT_WITHHELD_MEMBERS: usize = 64;
/// The commit-epoch lookups between two deadline checks: one read chunk.
const EXPORT_EPOCH_CHUNK: usize = 256;
/// The local sequences one epoch chunk spans after its first.
const EXPORT_EPOCH_SPAN: u64 = 255;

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
    /// The most data members of one export (`export_members` less the manifest).
    pub(crate) data_members: usize,
    /// The most encoded data-member bytes of one export (`export_bytes`).
    pub(crate) bytes: usize,
    /// The most bytes one build reads (`export_read_bytes`).
    pub(crate) read_bytes: u64,
    /// The most produced-under epochs of one export (`export_mode_profiles`).
    pub(crate) mode_profiles: usize,
    /// The most claims of the `exports` Timeline (`exports_per_store`).
    pub(crate) exports: usize,
    /// The most new claims of one Principal per window (`exports_per_minute`).
    pub(crate) per_minute: u32,
    /// The time one build may take, below the five-second command deadline.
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
        exports: 1_024,
        per_minute: 8,
        build_budget: Duration::from_secs(2),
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
    pub(crate) claim_key: [u8; 32],
    pub(crate) consent_ref: EventId,
    pub(crate) consent_digest: [u8; 32],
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

/// Whose export one command builds, with the results roots it read.
#[derive(Clone, Copy)]
struct ExportSubjectV1<'a> {
    actor: EntityId,
    roots: &'a ResultsRootsV1,
}

impl ExportSubjectV1<'_> {
    fn is_results_root(self, timeline: TimelineId) -> bool {
        self.roots.is_results_root(self.actor, timeline)
    }
}

/// A committed export: its ID and its claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AdmittedExportV1 {
    pub(crate) export_id: EventId,
    pub(crate) claim: ExportClaimV1,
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

/// The `exports` Timeline: whether the store records it and its Events.
struct ExportScanV1 {
    recorded: bool,
    events: Vec<Event>,
}

/// One in-scope Timeline of a fresh cut, with its segment-local head.
struct ExportCutTimelineV1 {
    id: TimelineId,
    local_head: u64,
    /// The metadata of a readable Timeline; `None` for one pinned unavailable.
    meta: Option<TimelineMeta>,
}

/// The pinned Timelines of a fresh cut, in member order: the `events` ones,
/// then the revisions, then the results root of the `ensemble` member.
struct ExportCutV1 {
    events: Vec<ExportCutTimelineV1>,
    ensemble: Option<ExportCutTimelineV1>,
}

impl ExportCutV1 {
    /// The number of its Timeline members.
    fn export_cut_len(&self) -> usize {
        self.events.len() + usize::from(self.ensemble.is_some())
    }

    /// Each pinned Timeline with its member among `built`, which holds the
    /// `events` members first and the `ensemble` member last.
    fn export_cut_members<'a>(
        &'a self,
        built: &'a [BuiltExportMemberV1],
    ) -> impl Iterator<Item = (&'a ExportCutTimelineV1, &'a BuiltExportMemberV1)> {
        self.events
            .iter()
            .zip(built)
            .chain(self.ensemble.iter().zip(built.last()))
    }
}

/// One stored claim, as a read finds it.
struct StoredExportV1 {
    export_id: EventId,
    seq: Seq,
    claim: ExportClaimV1,
    /// The export seal the claim names.
    seal_id: Option<[u8; 16]>,
    payload: Vec<u8>,
    roots: ResultsRootsV1,
}

impl StoredExportV1 {
    const fn subject(&self) -> ExportSubjectV1<'_> {
        ExportSubjectV1 {
            actor: self.claim.actor_entity_id,
            roots: &self.roots,
        }
    }
}

/// One built data member: its manifest row, its bytes unless its evidence
/// is missing, and for a stored revision the epoch it was committed under.
struct BuiltExportMemberV1 {
    row: ExportManifestRowV1,
    bytes: Option<Vec<u8>>,
    epoch: Option<NonZeroU64>,
    /// The Timeline read behind the member, which a fold reads again.
    #[cfg(target_os = "linux")]
    read: Option<ExportMemberReadBackV1>,
}

/// The metadata and own-segment Events one Timeline member was built from.
#[cfg(target_os = "linux")]
struct ExportMemberReadBackV1 {
    meta: TimelineMeta,
    events: Vec<Event>,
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
    /// A running total, the member count or the epoch count passed `maximum`.
    TooLarge { maximum: u64 },
    /// The build's own deadline passed.
    DeadlineExceeded,
    /// The binding port failed a commit-epoch lookup.
    Binding(GatewayModeBindingErrorV1),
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
}

/// The claim of `commit`'s key, if one committed (section 7 step 5).
///
/// # Errors
/// [`SubjectExportFailureV1::IdempotencyConflict`] for a claim of another
/// request, the internal-failure arm for a corrupt payload, and the store
/// failures of the Timeline read.
pub(crate) fn lookup_subject_export(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
) -> ExportResult<Option<AdmittedExportV1>> {
    scan_subject_exports(host).and_then(|scan| {
        export_roots(host).and_then(|roots| find_export_claim(&scan.events, commit, &roots))
    })
}

/// The commit command of section 7 step 7.
///
/// It re-runs the claim lookup first: a claim of the same request is the
/// exact retry, one of another request a conflict. A fresh request is
/// checked against the per-minute quota and the ceiling, its cut is pinned
/// and built under its own totals and a deadline `build_budget` after `now`,
/// the Timeline is opened if it is absent, the claim is appended, and only
/// then is the claim counted.
///
/// # Errors
/// The refusals of section 7, the internal-failure arm and the store
/// failures; nothing is appended on any of them.
pub(crate) fn commit_subject_export(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    admission: &ExportAdmissionV1,
    now: Instant,
) -> ExportResult<AdmittedExportV1> {
    let scan = probe::timed(&probe::SCAN, || scan_subject_exports(host))?;
    export_roots(host).and_then(|roots| {
        find_export_claim(&scan.events, commit, &roots)?.map_or_else(
            || claim_subject_export(host, &scan, commit, (admission, &roots), now),
            Ok,
        )
    })
}

/// One page of the export `read` names (section 8 steps 5 to 7).
///
/// # Errors
/// [`SubjectExportFailureV1::NotFound`] for no claim or another caller's,
/// [`SubjectExportFailureV1::StaleCursor`] for a cursor of another
/// redaction generation, [`SubjectExportFailureV1::CursorOutOfRange`] for an
/// index past the export, a passed build deadline, the internal-failure arm
/// and the store failures.
pub(crate) fn read_subject_export_page(
    host: &mut ErasureExecutionHostV1,
    read: &ExportPageReadV1,
    limits: &ExportLimitsV1,
    now: Instant,
) -> ExportResult<SubjectExportPageV1> {
    let (stored, generation, start) = export_page_origin(host, read)?;
    let rebuilt = rebuild_subject_export(host, &stored, limits, now)?;
    export_claim_binding(
        host.gateway_mode_binding(),
        stored.seq,
        stored.claim.mode_profile_digest,
    )
    .map(|mode| export_page(&stored, generation, start, &rebuilt, mode))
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

/// The bytes of the member `read.index` names (section 9 step 6): the
/// manifest for index 0, which rebuilds every member, else that member only.
///
/// # Errors
/// [`SubjectExportFailureV1::MemberDeleted`] for a member whose evidence is
/// missing, [`SubjectExportFailureV1::NotFound`] as the lookup answers it, a
/// passed build deadline, the internal-failure arm (also for an index past
/// the export, which the lookup refused before) and the store failures.
pub(crate) fn build_subject_export_member(
    host: &mut ErasureExecutionHostV1,
    read: &ExportMemberReadV1,
    limits: &ExportLimitsV1,
    now: Instant,
) -> ExportResult<Vec<u8>> {
    let stored = stored_subject_export(host, read.export_id, read.principal_id, read.actor)?;
    match read.index.checked_sub(1) {
        None => {
            rebuild_subject_export(host, &stored, limits, now).map(|built| built.manifest_bytes)
        }
        Some(data_index) => export_later_bytes(host, &stored, data_index, limits, now),
    }
}

/// The bytes of member `data_index + 1`: the `EXP1` member, the last one of
/// an export with a seal, which rebuilds every member, else that member only.
fn export_later_bytes(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
    data_index: u64,
    limits: &ExportLimitsV1,
    now: Instant,
) -> ExportResult<Vec<u8>> {
    if stored.seal_id.is_some() && data_index + 1 == export_member_count(&stored.claim) {
        rebuild_subject_export(host, stored, limits, now).and_then(|built| {
            built
                .records
                .map(|records| records.bytes)
                .ok_or(SubjectExportFailureV1::Internal)
        })
    } else {
        export_data_member_bytes(host, stored, data_index, limits, now)
    }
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

/// The read bounds of the `exports` Timeline scan (P23).
const fn export_scan_bounds() -> EventReadBounds {
    EventReadBounds::new_with_total_bytes(
        MAX_EXPORT_CLAIM_BYTES_V1,
        SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1.len(),
        0,
        usize::MAX,
        SCAN_TOTAL_BYTES,
    )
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

/// Read the `exports` Timeline by its identity; a store that does not
/// record it holds no export.
fn scan_subject_exports(host: &mut ErasureExecutionHostV1) -> ExportResult<ExportScanV1> {
    export_timeline_recorded(host).and_then(|recorded| {
        export_scan_events(host, recorded).map(|events| ExportScanV1 { recorded, events })
    })
}

fn export_scan_events(
    host: &mut ErasureExecutionHostV1,
    recorded: bool,
) -> ExportResult<Vec<Event>> {
    if !recorded {
        return Ok(Vec::new());
    }
    host.read_fenced(|reads| {
        reads.read_bounded(
            subject_exports_timeline(),
            SeqRange::all(),
            export_scan_bounds(),
        )
    })
    .map_err(SubjectExportFailureV1::from)
}

fn is_export_claim(event: &Event) -> bool {
    event.event_type.as_str() == SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1
}

/// The `EXQ2` of a claim Event; one that does not decode to its own bytes
/// is the internal-failure arm.
fn export_claim_of(event: &Event, roots: &ResultsRootsV1) -> ExportResult<ExportClaimV2> {
    let is_root = |actor, timeline| roots.is_results_root(actor, timeline);
    decode_export_claim_v2(event.payload.as_slice(), &is_root)
        .ok()
        .ok_or(SubjectExportFailureV1::Internal)
}

/// The claim of `commit`'s key among `events`, if any, when it is of the
/// same request: the request digest it recomputes from its `EXQ2` field 4
/// equals the presented request's (P24).
fn find_export_claim(
    events: &[Event],
    commit: &ExportCommitV1,
    roots: &ResultsRootsV1,
) -> ExportResult<Option<AdmittedExportV1>> {
    let entity = export_claim_entity_v1(&commit.claim_key);
    let presented = subject_export_request_digest_v1(commit.include);
    events
        .iter()
        .find(|event| is_export_claim(event) && event.entity == entity)
        .map(|event| {
            export_claim_of(event, roots).and_then(|stored| {
                let claim = stored.claim;
                (subject_export_request_digest_v1(claim.include) == presented)
                    .then_some(AdmittedExportV1 {
                        export_id: event.id,
                        claim,
                    })
                    .ok_or(SubjectExportFailureV1::IdempotencyConflict)
            })
        })
        .transpose()
}

/// Commit a fresh request (section 7 steps 7.2 to 7.9).
fn claim_subject_export(
    host: &mut ErasureExecutionHostV1,
    scan: &ExportScanV1,
    commit: &ExportCommitV1,
    (admission, roots): (&ExportAdmissionV1, &ResultsRootsV1),
    now: Instant,
) -> ExportResult<AdmittedExportV1> {
    let limits = &admission.limits;
    let mut quota = admission
        .quota
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    quota
        .check_export_quota(commit.principal_id, now, limits.per_minute)
        .map_err(|retry_after| SubjectExportFailureV1::QuotaExceeded { retry_after })?;
    require_export_headroom(&scan.events, limits.exports)?;
    let release = admission.release.as_ref();
    let cut = build_export_claim(host, commit, (admission, roots), now);
    let claim = cut.and_then(|(claim, built)| {
        #[cfg(target_os = "linux")]
        let seal_id = probe::timed(&probe::SEAL, || {
            seal_new_export(host, &claim, &built, release, limits)
        });
        #[cfg(not(target_os = "linux"))]
        let seal_id: ExportResult<Option<[u8; 16]>> = {
            let _ = (release, built);
            Ok(None)
        };
        seal_id.map(|seal_id| ExportClaimV2 { claim, seal_id })
    })?;
    let appended = probe::timed(&probe::APPEND, || {
        append_export_claim(host, scan.recorded, commit, (&claim, roots))
    })
    .inspect(|_| {
        quota.count_export_claim(commit.principal_id, now);
    });
    drop(quota);
    appended.map(|event| AdmittedExportV1 {
        export_id: event.id,
        claim: claim.claim,
    })
}

/// The ceiling of P23: one more claim must fit `exports_per_store`.
const fn require_export_headroom(events: &[Event], maximum: usize) -> ExportResult<()> {
    if events.len() < maximum {
        Ok(())
    } else {
        Err(SubjectExportFailureV1::StoreFull)
    }
}

/// Pin and build the cut of a fresh request and the claim that records it
/// (section 7 steps 7.4 to 7.6, and field 7 read inside this command).
fn build_export_claim(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    (admission, roots): (&ExportAdmissionV1, &ResultsRootsV1),
    now: Instant,
) -> ExportResult<(ExportClaimV1, Vec<BuiltExportMemberV1>)> {
    let limits = &admission.limits;
    let mut budget = export_budget(limits, now);
    let pins = (&admission.excluded, roots, &mut budget);
    let (cut, revisions) = probe::timed(&probe::PINS, || export_pins(host, commit, pins, limits))?;
    let subject = ExportSubjectV1 {
        actor: commit.actor,
        roots,
    };
    let admitted = build_export_cut(host, subject, (&cut, &revisions), &mut budget, limits)
        .and_then(|built| {
            probe::timed(&probe::EPOCH, || {
                export_produced_under_epochs(host, &cut, &built, &budget, limits)
            })
            .map(|epochs| (built, epochs))
        })
        .map_err(|error| export_admission_failure(error, limits));
    let (built, produced_under_epochs) = admitted?;
    export_binding_digest(host.gateway_mode_binding()).map(|mode_profile_digest| {
        let claim = ExportClaimV1 {
            principal_id: commit.principal_id,
            actor_entity_id: commit.actor,
            include: commit.include,
            consent_ref: commit.consent_ref,
            consent_digest: commit.consent_digest,
            mode_profile_digest,
            produced_under_epochs,
            timelines: export_claim_timelines(&cut, &built),
            revisions: revisions.iter().map(export_claim_revision).collect(),
        };
        (claim, built)
    })
}

/// The pin a loaded revision records in the claim.
const fn export_claim_revision(member: &ExportRevisionMemberV1) -> ExportClaimRevisionV1 {
    ExportClaimRevisionV1 {
        key: member.key,
        available_at_creation: member.present.is_some(),
    }
}

/// The cut of `commit`'s actor and the revisions loaded beside it, which
/// the pinning charged to `budget`.
fn export_pins(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    (excluded, roots, budget): (&ExportExcludedV1, &ResultsRootsV1, &mut ExportReadBudgetV1),
    limits: &ExportLimitsV1,
) -> ExportResult<(ExportCutV1, Vec<ExportRevisionMemberV1>)> {
    export_full_cut(host, commit, (excluded, roots), limits).and_then(|cut| {
        export_revision_pins(host, commit, (cut.export_cut_len(), budget), limits)
            .map(|revisions| (cut, revisions))
    })
}

/// The `events` cut and the `ensemble` pin of `commit`, together within the
/// member bound.
fn export_full_cut(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    (excluded, roots): (&ExportExcludedV1, &ResultsRootsV1),
    limits: &ExportLimitsV1,
) -> ExportResult<ExportCutV1> {
    let excluded = excluded.export_excluded_timelines(commit.actor, roots);
    export_cut(host, commit, &excluded, limits)
        .and_then(|events| {
            export_ensemble_pin(host, commit, roots)
                .map(|ensemble| ExportCutV1 { events, ensemble })
        })
        .and_then(|cut| export_bounded_cut(cut, limits))
}

/// `cut`, refused when its Timeline members pass the member bound.
fn export_bounded_cut(cut: ExportCutV1, limits: &ExportLimitsV1) -> ExportResult<ExportCutV1> {
    if cut.export_cut_len() > limits.data_members {
        return Err(export_member_bound_failure(limits));
    }
    Ok(cut)
}

/// The admission refusal of more members than `limits.data_members`.
fn export_member_bound_failure(limits: &ExportLimitsV1) -> SubjectExportFailureV1 {
    SubjectExportFailureV1::Gateway(GatewayError::ExportBuildTooLarge {
        maximum: subject_export_bound(limits.data_members),
    })
}

/// The current results root of `commit`'s actor, when `ensemble` is requested
/// and the store records it. The scope of the store is not listed for it.
fn export_ensemble_pin(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    roots: &ResultsRootsV1,
) -> ExportResult<Option<ExportCutTimelineV1>> {
    if !commit.include.ensemble {
        return Ok(None);
    }
    let root = roots.current(commit.actor);
    export_records(host, root)
        .and_then(|recorded| recorded.then(|| export_root_entry(host, root)).transpose())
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
            |timeline| export_available_entry(root, timeline),
        )
    })
}

/// The cut entry of a Timeline that is not read.
const fn export_unavailable_entry(id: TimelineId) -> ExportCutTimelineV1 {
    ExportCutTimelineV1 {
        id,
        local_head: 0,
        meta: None,
    }
}

/// The cut entry of the readable Timeline `timeline`.
fn export_available_entry(id: TimelineId, timeline: Timeline) -> ExportCutTimelineV1 {
    ExportCutTimelineV1 {
        id,
        local_head: timeline.head.as_u64(),
        meta: Some(timeline.meta),
    }
}

/// The read totals and deadline of one build that starts at `now`.
fn export_budget(limits: &ExportLimitsV1, now: Instant) -> ExportReadBudgetV1 {
    ExportReadBudgetV1 {
        deadline: now + limits.build_budget,
        remaining_read_bytes: limits.read_bytes,
    }
}

/// The in-scope Timelines of `commit`'s actor with their heads, a frozen or
/// withheld one pinned unavailable; none when events are not requested. Rooms
/// are left out by name.
fn export_cut(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    excluded: &[TimelineId],
    limits: &ExportLimitsV1,
) -> ExportResult<Vec<ExportCutTimelineV1>> {
    if !commit.include.events {
        return Ok(Vec::new());
    }
    host.read_fenced(|reads| {
        room_timelines(reads).and_then(|rooms| {
            let left_out = [excluded, rooms.as_slice()].concat();
            reads.export_subject_timeline_scope(commit.actor, &left_out, limits.data_members)
        })
    })
    .map_err(SubjectExportFailureV1::from)
    .and_then(|rows| export_cut_entries(host, &rows, limits))
}

/// The revisions of `commit`'s actor as stored, an erased one without
/// content; none when revisions are not requested.
///
/// A revision pinned available is rebuilt from its current state on read.
///
/// The members of the cut and the revisions together stay within
/// `limits.data_members`; `cut_members` Timelines are already pinned. Each
/// loaded revision is charged to `budget`.
fn export_revision_pins(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    (cut_members, budget): (usize, &mut ExportReadBudgetV1),
    limits: &ExportLimitsV1,
) -> ExportResult<Vec<ExportRevisionMemberV1>> {
    if !commit.include.revisions {
        return Ok(Vec::new());
    }
    let room = limits.data_members.saturating_sub(cut_members);
    host.command_sender()
        .and_then(|mut commands| {
            commands.with_gateway_revisions(|port| {
                pin_subject_revisions(
                    port,
                    commit.actor,
                    (room, limits.data_members),
                    (budget, limits),
                )
            })
        })
        .map_err(SubjectExportFailureV1::from)
        .and_then(|pinned| pinned.map_err(|error| export_admission_failure(error, limits)))
}

/// Every revision of `actor`, erased ones included, in key order; more than
/// `room` of them is past the member bound `maximum`. Pinning stops at the
/// first revision that passes the read total or the deadline.
fn pin_subject_revisions(
    port: &dyn GatewayRevisionPortV1,
    actor: EntityId,
    (room, maximum): (usize, usize),
    (budget, limits): (&mut ExportReadBudgetV1, &ExportLimitsV1),
) -> BuildResult<Vec<ExportRevisionMemberV1>> {
    let keys = port
        .gateway_revisions_of_subject(actor, room)
        .map_err(export_revision_failure)?;
    if keys.len() > room {
        return Err(ExportBuildErrorV1::TooLarge {
            maximum: subject_export_bound(maximum),
        });
    }
    keys.into_iter()
        .map(|key| pin_revision(port, key, budget, limits))
        .collect()
}

/// Revision `key` as stored, stored or erased, charged to `budget` and
/// checked against its deadline.
fn pin_revision(
    port: &dyn GatewayRevisionPortV1,
    key: GatewayRevisionKeyV1,
    budget: &mut ExportReadBudgetV1,
    limits: &ExportLimitsV1,
) -> BuildResult<ExportRevisionMemberV1> {
    port.load_gateway_revision(key)
        .map_err(export_revision_failure)
        .and_then(|state| state.ok_or(ExportBuildErrorV1::Internal))
        .map(|state| ExportRevisionMemberV1::from(&state))
        .and_then(|member| {
            charge_export_revision(budget, &member, limits)
                .and_then(|()| export_deadline_check(budget.deadline, Instant::now()))
                .map(|()| member)
        })
}

/// The cut entries of the scope `rows`, refused when they pass the member
/// bound.
fn export_cut_entries(
    host: &mut ErasureExecutionHostV1,
    rows: &[HostTimelineScopeRowV1],
    limits: &ExportLimitsV1,
) -> ExportResult<Vec<ExportCutTimelineV1>> {
    if rows.len() > limits.data_members {
        return Err(export_member_bound_failure(limits));
    }
    rows.iter()
        .map(|row| export_cut_timeline(host, row))
        .collect()
}

/// The cut entry of one scope row: a readable Timeline with its metadata and
/// head, any other pinned unavailable without a read.
fn export_cut_timeline(
    host: &mut ErasureExecutionHostV1,
    row: &HostTimelineScopeRowV1,
) -> ExportResult<ExportCutTimelineV1> {
    if row.frozen || row.withheld {
        return Ok(ExportCutTimelineV1 {
            id: row.id,
            local_head: 0,
            meta: None,
        });
    }
    host.read_fenced(|reads| reads.timeline(row.id))
        .map_err(SubjectExportFailureV1::from)
        .and_then(|found| found.ok_or(SubjectExportFailureV1::Internal))
        .map(|timeline| ExportCutTimelineV1 {
            id: row.id,
            local_head: timeline.head.as_u64(),
            meta: Some(timeline.meta),
        })
}

/// A count as an unsigned bound.
fn subject_export_bound(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// Build every Timeline of a fresh cut, each under the `Export` fence, then
/// the already loaded `revisions`, under one running total.
fn build_export_cut(
    host: &mut ErasureExecutionHostV1,
    subject: ExportSubjectV1<'_>,
    (cut, revisions): (&ExportCutV1, &[ExportRevisionMemberV1]),
    budget: &mut ExportReadBudgetV1,
    limits: &ExportLimitsV1,
) -> BuildResult<Vec<BuiltExportMemberV1>> {
    let mut total = 0;
    let members = cut
        .events
        .iter()
        .map(|timeline| {
            build_cut_member(host, subject, timeline, budget, limits)
                .and_then(|member| charge_export_member(&mut total, member, budget, limits))
        })
        .collect::<BuildResult<Vec<_>>>();
    members
        .and_then(|members| {
            build_revision_members(
                members,
                subject.actor,
                revisions,
                (&mut total, &*budget),
                limits,
            )
        })
        .and_then(|members| {
            build_ensemble_member(host, subject, (members, cut), (&mut total, budget), limits)
        })
}

/// `members` followed by the `ensemble` member of `cut`, if it pins one,
/// charged to `total`.
fn build_ensemble_member(
    host: &mut ErasureExecutionHostV1,
    subject: ExportSubjectV1<'_>,
    (mut members, cut): (Vec<BuiltExportMemberV1>, &ExportCutV1),
    (total, budget): (&mut usize, &mut ExportReadBudgetV1),
    limits: &ExportLimitsV1,
) -> BuildResult<Vec<BuiltExportMemberV1>> {
    cut.ensemble
        .iter()
        .try_for_each(|root| {
            build_cut_member(host, subject, root, budget, limits)
                .map(|member| export_as_ensemble(member, root.id))
                .and_then(|member| charge_export_member(total, member, budget, limits))
                .map(|member| members.push(member))
        })
        .map(|()| members)
}

/// The member of the results root `root` as the `ensemble` member.
const fn export_as_ensemble(
    mut member: BuiltExportMemberV1,
    root: TimelineId,
) -> BuiltExportMemberV1 {
    member.row.source = ExportDataSourceV1::Ensemble(root);
    member
}

/// `members` followed by the members of the loaded `revisions`, each charged
/// to `total`; their read cost was charged when they were loaded.
fn build_revision_members(
    members: Vec<BuiltExportMemberV1>,
    actor: EntityId,
    revisions: &[ExportRevisionMemberV1],
    (total, budget): (&mut usize, &ExportReadBudgetV1),
    limits: &ExportLimitsV1,
) -> BuildResult<Vec<BuiltExportMemberV1>> {
    revisions.iter().try_fold(members, |mut members, revision| {
        built_revision_member(actor, revision)
            .and_then(|member| charge_export_member(total, member, budget, limits))
            .map(|member| {
                members.push(member);
                members
            })
    })
}

/// The member of one cut entry: unavailable ones are never read.
fn build_cut_member(
    host: &mut ErasureExecutionHostV1,
    subject: ExportSubjectV1<'_>,
    timeline: &ExportCutTimelineV1,
    budget: &mut ExportReadBudgetV1,
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    timeline.meta.as_ref().map_or_else(
        || Ok(frozen_export_member(timeline.id)),
        |meta| build_timeline_member(host, subject, meta, timeline.local_head, budget, limits),
    )
}

/// Add `member`'s bytes to the build's running total, then check the total
/// against `export_bytes` and the build's deadline (P28 step 7.5).
fn charge_export_member(
    total: &mut usize,
    member: BuiltExportMemberV1,
    budget: &ExportReadBudgetV1,
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    *total = total.saturating_add(member.bytes.as_ref().map_or(0, Vec::len));
    if *total > limits.bytes {
        return Err(ExportBuildErrorV1::TooLarge {
            maximum: subject_export_bound(limits.bytes),
        });
    }
    export_deadline_check(budget.deadline, Instant::now()).map(|()| member)
}

/// The deadline check at instant `now`: the deadline itself has passed.
fn export_deadline_check(deadline: Instant, now: Instant) -> BuildResult<()> {
    (now < deadline)
        .then_some(())
        .ok_or(ExportBuildErrorV1::DeadlineExceeded)
}

/// Build the `events` member of `meta` up to `local_head` (P10, P17): a
/// frozen fence is `evidence-missing`, any withheld row `redacted-views`.
fn build_timeline_member(
    host: &mut ErasureExecutionHostV1,
    subject: ExportSubjectV1<'_>,
    meta: &TimelineMeta,
    local_head: u64,
    budget: &mut ExportReadBudgetV1,
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    let read = probe::timed(&probe::READ, || {
        host.read_sender()
            .map_err(ExportReadErrorV1::Host)
            .and_then(|mut reads| reads.read_export_timeline_member(meta, local_head, budget))
    });
    export_member_of_read(read, (meta, subject, local_head), limits)
}

/// The member of `meta` from its read: a frozen fence is `evidence-missing`.
fn export_member_of_read(
    read: Result<ExportTimelineReadV1, ExportReadErrorV1>,
    (meta, subject, local_head): (&TimelineMeta, ExportSubjectV1<'_>, u64),
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    match read {
        Ok(read) => probe::timed(&probe::MEMBER, || {
            export_read_member(meta, subject, local_head, &read, limits)
        })
        .map(|member| export_keep_read(member, meta, read)),
        Err(ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen)) => {
            Ok(frozen_export_member(meta.id))
        }
        Err(error) => Err(subject_export_read_error(error, limits)),
    }
}

/// `member` with the read it was built from; only Linux builds fold it.
fn export_keep_read(
    member: BuiltExportMemberV1,
    meta: &TimelineMeta,
    read: ExportTimelineReadV1,
) -> BuiltExportMemberV1 {
    #[cfg(target_os = "linux")]
    {
        let mut member = member;
        member.read = Some(ExportMemberReadBackV1 {
            meta: meta.clone(),
            events: read.events,
        });
        member
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (meta, read);
        member
    }
}

/// A read error of the build: a host error stays one, a store with fewer
/// Events than the pinned head is the internal-failure arm.
const fn subject_export_read_error(
    error: ExportReadErrorV1,
    limits: &ExportLimitsV1,
) -> ExportBuildErrorV1 {
    match error {
        ExportReadErrorV1::Host(error) => ExportBuildErrorV1::Host(error),
        ExportReadErrorV1::Consent(refusal) => ExportBuildErrorV1::Consent(refusal),
        ExportReadErrorV1::Incomplete => ExportBuildErrorV1::Internal,
        bound => bounded_read_error(bound, limits),
    }
}

/// A read refusal by a bound: a size, or the passed deadline otherwise.
const fn bounded_read_error(
    error: ExportReadErrorV1,
    limits: &ExportLimitsV1,
) -> ExportBuildErrorV1 {
    match error {
        ExportReadErrorV1::ReadBytesExceeded => ExportBuildErrorV1::TooLarge {
            maximum: limits.read_bytes,
        },
        _ => ExportBuildErrorV1::DeadlineExceeded,
    }
}

/// The `evidence-missing` member of a frozen Timeline: no bytes, never read.
///
/// The build at creation uses it for a hidden Timeline too, because it keeps
/// only that the member has no bytes; every read derives the reason again.
const fn frozen_export_member(timeline: TimelineId) -> BuiltExportMemberV1 {
    unread_export_member(timeline, SubjectExportMemberFactV1::TimelineFrozen)
}

/// The `evidence-missing` member of a Timeline the store hides for
/// geographic evidence: no bytes, never read.
const fn hidden_export_member(timeline: TimelineId) -> BuiltExportMemberV1 {
    unread_export_member(timeline, SubjectExportMemberFactV1::TimelineHidden)
}

/// A Timeline member without bytes, for the reason `fact` names.
const fn unread_export_member(
    timeline: TimelineId,
    fact: SubjectExportMemberFactV1,
) -> BuiltExportMemberV1 {
    BuiltExportMemberV1 {
        row: ExportManifestRowV1 {
            source: ExportDataSourceV1::Timeline(timeline),
            fact,
            content: None,
        },
        bytes: None,
        epoch: None,
        #[cfg(target_os = "linux")]
        read: None,
    }
}

/// The member of `meta` from the Events `read` found: a results root of the
/// subject is the `ensemble` member, any other Timeline an `events` member.
fn export_read_member(
    meta: &TimelineMeta,
    subject: ExportSubjectV1<'_>,
    local_head: u64,
    read: &ExportTimelineReadV1,
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    if subject.is_results_root(meta.id) {
        export_ensemble_member(meta.id, subject.actor, local_head, read, limits)
    } else {
        export_events_member(meta, subject.actor, local_head, read, limits)
    }
}

/// The `ensemble` member of the results root from the Events `read` found.
fn export_ensemble_member(
    root: TimelineId,
    actor: EntityId,
    local_head: u64,
    read: &ExportTimelineReadV1,
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    export_ensemble_rows_v1(&read.events, local_head, &export_disclosed_record)
        .ok()
        .ok_or(ExportBuildErrorV1::Internal)
        .and_then(|rows| export_ensemble_rows_member(root, actor, rows, limits))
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
            _ => Ok(None),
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

/// The `ensemble` member holding `rows`.
///
/// An encoder refusal is the member's size: `EXC1` refuses only a member over
/// 8 MiB, because no disclosed row the export computes is subject-controlled.
fn export_ensemble_rows_member(
    root: TimelineId,
    actor: EntityId,
    rows: Vec<ExportEnsembleRowV1>,
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    let withheld = rows
        .iter()
        .any(|row| matches!(row, ExportEnsembleRowV1::Withheld(_)));
    let member = ExportEnsembleMemberV1 {
        timeline_id: root,
        rows,
    };
    let too_large = export_bytes_too_large(limits);
    encode_export_ensemble_member_v1(&member, actor)
        .ok()
        .ok_or(too_large)
        .map(|bytes| {
            let source = ExportDataSourceV1::Ensemble(root);
            export_built_member(source, export_readable_fact(withheld), bytes, None)
        })
}

/// The fact of a readable Timeline member, by whether it withholds a row.
const fn export_readable_fact(withheld: bool) -> SubjectExportMemberFactV1 {
    if withheld {
        SubjectExportMemberFactV1::TimelineWithheld
    } else {
        SubjectExportMemberFactV1::TimelineReadable
    }
}

/// The build refusal of a member past `export_bytes`.
fn export_bytes_too_large(limits: &ExportLimitsV1) -> ExportBuildErrorV1 {
    ExportBuildErrorV1::TooLarge {
        maximum: subject_export_bound(limits.bytes),
    }
}

/// The member of `meta` from the Events `read` found.
///
/// An encoder refusal is the member's size: `EXE2` refuses only a member
/// over 8 MiB, because the rows the export computes are always disclosable.
fn export_events_member(
    meta: &TimelineMeta,
    actor: EntityId,
    local_head: u64,
    read: &ExportTimelineReadV1,
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    export_event_rows_v1(&read.events, local_head, actor)
        .ok()
        .ok_or(ExportBuildErrorV1::Internal)
        .and_then(|rows| export_rows_member(meta, actor, rows, limits))
}

/// The member of `meta` holding `rows`, with its Fork point.
fn export_rows_member(
    meta: &TimelineMeta,
    actor: EntityId,
    rows: Vec<ExportEventRowV1>,
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    let withheld = rows
        .iter()
        .any(|row| matches!(row, ExportEventRowV1::Withheld(_)));
    let member = ExportEventsMemberV1 {
        timeline_id: meta.id,
        actor_owned: meta.owner == Some(actor),
        fork: meta.fork_point.map(|(parent, fork_seq)| ExportForkPointV1 {
            parent,
            fork_seq: fork_seq.as_u64(),
        }),
        rows,
    };
    let fact = export_readable_fact(withheld);
    let too_large = export_bytes_too_large(limits);
    encode_export_events_member_v1(&member, actor)
        .ok()
        .ok_or(too_large)
        .map(|bytes| export_built_member(ExportDataSourceV1::Timeline(meta.id), fact, bytes, None))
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
        bytes: Some(bytes),
        epoch,
        #[cfg(target_os = "linux")]
        read: None,
    }
}

/// The distinct epochs of every exported commit, ascending (section 6).
///
/// Each Event of each `events` member readable at creation counts, kept or
/// withheld, up to its pinned head; each stored revision its own commit. A
/// commit with no epoch record (written while the store was unbound) and a
/// frozen or hidden member contribute nothing (C20).
fn export_produced_under_epochs(
    host: &mut ErasureExecutionHostV1,
    cut: &ExportCutV1,
    built: &[BuiltExportMemberV1],
    budget: &ExportReadBudgetV1,
    limits: &ExportLimitsV1,
) -> BuildResult<Vec<NonZeroU64>> {
    let mut epochs = BTreeSet::new();
    let binding: &dyn GatewayModeBindingPortV1 = host.gateway_mode_binding();
    cut.export_cut_members(built)
        .filter(|(_, member)| member.row.content.is_some())
        .try_for_each(|(timeline, _)| {
            export_timeline_epochs(
                binding,
                timeline,
                &mut epochs,
                (budget.deadline, &Instant::now),
            )
        })?;
    epochs.extend(built.iter().filter_map(|member| member.epoch));
    let epochs: Vec<NonZeroU64> = epochs.into_iter().collect();
    if epochs.len() > limits.mode_profiles {
        Err(ExportBuildErrorV1::TooLarge {
            maximum: subject_export_bound(limits.mode_profiles),
        })
    } else {
        Ok(epochs)
    }
}

/// Add the commit epoch of every local sequence of `timeline` to `epochs`.
///
/// The lookups run in chunks of 256 sequences, and the build's deadline is
/// checked with `clock` after each chunk, so a deadline overrun is at most
/// one chunk (P28 step 7.5).
fn export_timeline_epochs(
    binding: &dyn GatewayModeBindingPortV1,
    timeline: &ExportCutTimelineV1,
    epochs: &mut BTreeSet<NonZeroU64>,
    (deadline, clock): (Instant, &dyn Fn() -> Instant),
) -> BuildResult<()> {
    (1..=timeline.local_head)
        .step_by(EXPORT_EPOCH_CHUNK)
        .try_for_each(|first| {
            let last = timeline
                .local_head
                .min(first.saturating_add(EXPORT_EPOCH_SPAN));
            (first..=last)
                .try_for_each(|seq| {
                    binding
                        .load_commit_epoch(timeline.id, Seq::from_u64(seq))
                        .map(|found| epochs.extend(found))
                        .map_err(ExportBuildErrorV1::Binding)
                })
                .and_then(|()| export_deadline_check(deadline, clock()))
        })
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

/// The `EXQ1` field 9 of a built cut: each Timeline, its head and whether
/// it was readable at creation (P19).
fn export_claim_timelines(
    cut: &ExportCutV1,
    built: &[BuiltExportMemberV1],
) -> Vec<ExportClaimTimelineV1> {
    let mut pinned: Vec<ExportClaimTimelineV1> = cut
        .export_cut_members(built)
        .map(|(timeline, member)| ExportClaimTimelineV1 {
            timeline_id: timeline.id,
            local_head: timeline.local_head,
            available_at_creation: member.row.content.is_some(),
        })
        .collect();
    pinned.sort_by_key(|timeline| timeline.timeline_id);
    pinned
}

/// The pinned results root of `claim`, its `ensemble` member: the one of the
/// epoch that was current when the claim was made.
fn export_pinned_root<'a>(
    claim: &'a ExportClaimV1,
    roots: &ResultsRootsV1,
) -> Option<&'a ExportClaimTimelineV1> {
    claim
        .timelines
        .iter()
        .find(|pinned| roots.is_results_root(claim.actor_entity_id, pinned.timeline_id))
}

/// The pinned Timelines of the `events` members of `claim`, in member order.
fn export_pinned_events<'a>(
    claim: &'a ExportClaimV1,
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
    claim: &'a ExportClaimV1,
    roots: &'a ResultsRootsV1,
) -> impl Iterator<Item = bool> + 'a {
    export_pinned_events(claim, roots)
        .map(|pinned| pinned.available_at_creation)
        .chain(
            claim
                .revisions
                .iter()
                .map(|pinned| pinned.available_at_creation),
        )
        .chain(
            export_pinned_root(claim, roots)
                .into_iter()
                .map(|pinned| pinned.available_at_creation),
        )
}

/// The `ensemble` member of the pinned results root, rebuilt as any pinned
/// Timeline is.
fn pinned_ensemble_member(
    host: &mut ErasureExecutionHostV1,
    subject: ExportSubjectV1<'_>,
    pinned: &ExportClaimTimelineV1,
    budget: &mut ExportReadBudgetV1,
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    pinned_timeline_member(host, subject, pinned, budget, limits)
        .map(|member| export_as_ensemble(member, pinned.timeline_id))
}

/// The build error of a refused fenced read.
const fn export_build_read_error(error: FencedReadErrorV1) -> ExportBuildErrorV1 {
    match error {
        FencedReadErrorV1::Host(error) | FencedReadErrorV1::Read(error) => {
            ExportBuildErrorV1::Host(error)
        }
        FencedReadErrorV1::Authority(refusal) => ExportBuildErrorV1::Consent(refusal),
    }
}

/// A build refusal at admission (P30): a size is the permanent `409`
/// variant, a passed deadline the retryable time-bound answer.
fn export_admission_failure(
    error: ExportBuildErrorV1,
    limits: &ExportLimitsV1,
) -> SubjectExportFailureV1 {
    match error {
        ExportBuildErrorV1::Host(error) => error.into(),
        ExportBuildErrorV1::Consent(refusal) => {
            SubjectExportFailureV1::Store(CoreError::ConsentAuthority(refusal))
        }
        ExportBuildErrorV1::Internal => SubjectExportFailureV1::Internal,
        shaped => export_shaped_failure(shaped, limits),
    }
}

/// A build refusal by the export's binding or by a bound.
fn export_shaped_failure(
    error: ExportBuildErrorV1,
    limits: &ExportLimitsV1,
) -> SubjectExportFailureV1 {
    match error {
        ExportBuildErrorV1::Binding(error) => export_binding_failure(error),
        _ => export_bound_failure(error, limits),
    }
}

/// A build refusal by a bound: a size, or the passed deadline otherwise.
fn export_bound_failure(
    error: ExportBuildErrorV1,
    limits: &ExportLimitsV1,
) -> SubjectExportFailureV1 {
    SubjectExportFailureV1::Gateway(match error {
        ExportBuildErrorV1::TooLarge { maximum } => GatewayError::ExportBuildTooLarge { maximum },
        _ => GatewayError::EventReadTimeExceeded {
            maximum_micros: limits.export_budget_micros(),
        },
    })
}

/// A build refusal on a read: pinned bytes never grow, so a size is the
/// internal-failure arm (P30, P32); everything else as at admission.
fn export_rebuild_failure(
    error: ExportBuildErrorV1,
    limits: &ExportLimitsV1,
) -> SubjectExportFailureV1 {
    if matches!(error, ExportBuildErrorV1::TooLarge { .. }) {
        SubjectExportFailureV1::Internal
    } else {
        export_admission_failure(error, limits)
    }
}

/// Open the `exports` Timeline, unless the store records it (P21), and
/// append the claim; the commit command checked the ceiling before the
/// build.
fn append_export_claim(
    host: &mut ErasureExecutionHostV1,
    recorded: bool,
    commit: &ExportCommitV1,
    (claim, roots): (&ExportClaimV2, &ResultsRootsV1),
) -> ExportResult<Event> {
    let is_root = |actor, timeline| roots.is_results_root(actor, timeline);
    encode_export_claim_v2(claim, &is_root)
        .ok()
        .ok_or(SubjectExportFailureV1::Internal)
        .and_then(|payload| open_subject_exports_timeline(host, recorded).map(|()| payload))
        .and_then(|payload| {
            let draft = EventDraft::new(
                export_claim_entity_v1(&commit.claim_key),
                Kind::new(SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1),
                CanonicalBytes::from_vec(payload),
            );
            host.command_sender()
                .and_then(|mut commands| {
                    commands.append(subject_exports_timeline(), std::slice::from_ref(&draft))
                })
                .map_err(SubjectExportFailureV1::from)
        })
        .and_then(first_appended_export_event)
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
            export_claim_of(&event, &roots).map(|stored| StoredExportV1 {
                export_id: event.id,
                seq: event.seq,
                claim: stored.claim,
                seal_id: stored.seal_id,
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
fn export_member_count(claim: &ExportClaimV1) -> u64 {
    subject_export_bound(1 + claim.timelines.len() + claim.revisions.len())
}

/// The members of a stored export: those of its claim, and `EXP1` when it
/// has a seal.
fn export_stored_member_count(stored: &StoredExportV1) -> u64 {
    export_member_count(&stored.claim) + u64::from(stored.seal_id.is_some())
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

/// Rebuild every member of `stored`'s pinned cut and its manifest.
fn rebuild_subject_export(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
    limits: &ExportLimitsV1,
    now: Instant,
) -> ExportResult<RebuiltExportV1> {
    let mut budget = export_budget(limits, now);
    let members = rebuild_export_members(host, stored, &mut budget, limits)
        .map_err(|error| export_rebuild_failure(error, limits))?;
    let (produced_under, records) = probe::timed(&probe::RECORDS, || {
        export_manifest_inputs(host, stored, &members)
    })?;
    let manifest = export_manifest(stored, produced_under, &members, records.as_ref());
    probe::timed(&probe::MANIFEST, || {
        evaluate_export_manifest_v2(&manifest)
            .ok()
            .zip(encode_export_manifest_v2(&manifest).ok())
    })
    .map(|(evaluation, manifest_bytes)| RebuiltExportV1 {
        members,
        produced_under: manifest.produced_under,
        manifest_bytes,
        evaluation,
        records,
    })
    .ok_or(SubjectExportFailureV1::Internal)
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

/// The `EXM2` of the rebuilt `members` and, in an export with a seal, of its
/// `EXP1` member.
fn export_manifest(
    stored: &StoredExportV1,
    produced_under: Vec<GatewayModeBindingRecordV1>,
    members: &[BuiltExportMemberV1],
    records: Option<&ExportBuiltRecordsV1>,
) -> ExportManifestV2 {
    ExportManifestV2 {
        export_id: stored.export_id,
        principal_id: stored.claim.principal_id,
        actor_entity_id: stored.claim.actor_entity_id,
        include: stored.claim.include,
        produced_under,
        members: members
            .iter()
            .map(|member| ExportManifestMemberV2 {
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
        .find(|entry| source == ExportDataSourceV1::Timeline(entry.timeline_id))
        .map(|entry| export_record_digest_v1(&entry.manifest))
}

/// The content address and size of the `EXP1` member.
fn export_records_content(records: &ExportBuiltRecordsV1) -> ExportMemberContentV1 {
    ExportMemberContentV1 {
        digest: export_member_digest_v1(&records.bytes),
        byte_size: subject_export_bound(records.bytes.len()),
    }
}

/// Rebuild the pinned Timelines, then the pinned revisions, then the
/// `ensemble` member, under one running total.
fn rebuild_export_members(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
    budget: &mut ExportReadBudgetV1,
    limits: &ExportLimitsV1,
) -> BuildResult<Vec<BuiltExportMemberV1>> {
    let claim = &stored.claim;
    let actor = claim.actor_entity_id;
    let mut total = 0;
    let members = export_pinned_events(claim, &stored.roots)
        .map(|pinned| {
            pinned_timeline_member(host, stored.subject(), pinned, budget, limits)
                .and_then(|member| charge_export_member(&mut total, member, budget, limits))
        })
        .collect::<BuildResult<Vec<_>>>()?;
    // One port for all of them looks the person key up once.
    let revisions = read_revisions(host, |port| {
        claim
            .revisions
            .iter()
            .map(|pinned| pinned_revision(port, actor, *pinned, budget, limits))
            .collect::<BuildResult<Vec<_>>>()
    });
    revisions
        .and_then(|revisions| {
            build_revision_members(members, actor, &revisions, (&mut total, &*budget), limits)
        })
        .and_then(|members| {
            rebuild_ensemble_member(host, stored, members, (&mut total, budget), limits)
        })
}

/// `members` followed by the `ensemble` member of `claim`, if it pins one,
/// charged to `total`.
fn rebuild_ensemble_member(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
    mut members: Vec<BuiltExportMemberV1>,
    (total, budget): (&mut usize, &mut ExportReadBudgetV1),
    limits: &ExportLimitsV1,
) -> BuildResult<Vec<BuiltExportMemberV1>> {
    export_pinned_root(&stored.claim, &stored.roots)
        .into_iter()
        .try_for_each(|pinned| {
            pinned_ensemble_member(host, stored.subject(), pinned, budget, limits)
                .and_then(|member| charge_export_member(total, member, budget, limits))
                .map(|member| members.push(member))
        })
        .map(|()| members)
}

/// One pinned Timeline, from what the store answers for it now: a freeze
/// refuses it, and any other answer is [`recorded_timeline_member`].
fn pinned_timeline_member(
    host: &mut ErasureExecutionHostV1,
    subject: ExportSubjectV1<'_>,
    pinned: &ExportClaimTimelineV1,
    budget: &mut ExportReadBudgetV1,
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    let recorded = host.read_fenced(|reads| reads.timeline(pinned.timeline_id));
    if is_frozen(&recorded) {
        return Ok(frozen_export_member(pinned.timeline_id));
    }
    recorded
        .map_err(export_build_read_error)
        .and_then(|found| recorded_timeline_member(host, subject, (pinned, found), budget, limits))
}

/// The member of a pinned Timeline the fence does not refuse.
///
/// A pinned Timeline is never deleted, so one the store no longer finds is
/// hidden for geographic evidence. A member unavailable at creation is never
/// read again; any other is built from its recorded metadata.
fn recorded_timeline_member(
    host: &mut ErasureExecutionHostV1,
    subject: ExportSubjectV1<'_>,
    (pinned, found): (&ExportClaimTimelineV1, Option<Timeline>),
    budget: &mut ExportReadBudgetV1,
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    match found {
        None => Ok(hidden_export_member(pinned.timeline_id)),
        Some(_) if !pinned.available_at_creation => Ok(frozen_export_member(pinned.timeline_id)),
        Some(timeline) => build_timeline_member(
            host,
            subject,
            &timeline.meta,
            pinned.local_head,
            budget,
            limits,
        ),
    }
}

/// One pinned revision (P11, P17): a revision unavailable at creation is
/// never read again and keeps its structural record; a pinned revision the
/// store no longer finds is the internal-failure arm (P32). Its stored
/// content and 64 bytes are charged to the read total (P15), and it is
/// checked against the deadline.
fn pinned_revision(
    port: &dyn GatewayRevisionPortV1,
    actor: EntityId,
    pinned: ExportClaimRevisionV1,
    budget: &mut ExportReadBudgetV1,
    limits: &ExportLimitsV1,
) -> BuildResult<ExportRevisionMemberV1> {
    let member = if pinned.available_at_creation {
        load_export_revision(port, pinned.key)
    } else {
        Ok(ExportRevisionMemberV1 {
            key: pinned.key,
            subject: actor,
            present: None,
        })
    };
    member.and_then(|member| {
        charge_export_revision(budget, &member, limits)
            .and_then(|()| export_deadline_check(budget.deadline, Instant::now()))
            .map(|()| member)
    })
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

/// Charge one revision's stored content and its 64-byte overhead.
fn charge_export_revision(
    budget: &mut ExportReadBudgetV1,
    member: &ExportRevisionMemberV1,
    limits: &ExportLimitsV1,
) -> BuildResult<()> {
    let content = member
        .present
        .as_ref()
        .map_or(0, |present| subject_export_bound(present.content.len()));
    budget
        .remaining_read_bytes
        .checked_sub(content.saturating_add(EXPORT_READ_EVENT_OVERHEAD_V1))
        .map(|remaining| budget.remaining_read_bytes = remaining)
        .ok_or(ExportBuildErrorV1::TooLarge {
            maximum: limits.read_bytes,
        })
}

/// The bytes of data member `data_index` of `claim`, built alone.
fn export_data_member_bytes(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
    data_index: u64,
    limits: &ExportLimitsV1,
    now: Instant,
) -> ExportResult<Vec<u8>> {
    let mut budget = export_budget(limits, now);
    let mut total = 0;
    let index = usize::try_from(data_index).unwrap_or(usize::MAX);
    let events: Vec<&ExportClaimTimelineV1> =
        export_pinned_events(&stored.claim, &stored.roots).collect();
    let built = if let Some(pinned) = events.get(index) {
        pinned_timeline_member(host, stored.subject(), pinned, &mut budget, limits)
    } else {
        let index = index.saturating_sub(events.len());
        export_later_member(host, stored, index, &mut budget, limits)
    };
    built
        .and_then(|member| charge_export_member(&mut total, member, &budget, limits))
        .map_err(|error| export_rebuild_failure(error, limits))
        .and_then(export_served_bytes)
}

/// The member `index` places after the `events` members of `claim`: a
/// revision, or the `ensemble` member after the last one.
fn export_later_member(
    host: &mut ErasureExecutionHostV1,
    stored: &StoredExportV1,
    index: usize,
    budget: &mut ExportReadBudgetV1,
    limits: &ExportLimitsV1,
) -> BuildResult<BuiltExportMemberV1> {
    let claim = &stored.claim;
    let actor = claim.actor_entity_id;
    match claim.revisions.get(index) {
        Some(pinned) => read_revisions(host, |port| {
            pinned_revision(port, actor, *pinned, budget, limits)
        })
        .and_then(|member| built_revision_member(actor, &member)),
        None => export_pinned_root(claim, &stored.roots)
            .filter(|_| index == claim.revisions.len())
            .ok_or(ExportBuildErrorV1::Internal)
            .and_then(|pinned| {
                pinned_ensemble_member(host, stored.subject(), pinned, budget, limits)
            }),
    }
}

/// The bytes of a built member; one without bytes is refused by why.
fn export_served_bytes(member: BuiltExportMemberV1) -> ExportResult<Vec<u8>> {
    let refusal = export_no_bytes_refusal(member.row.fact);
    member.bytes.ok_or(refusal)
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

/// The content address and size of one `EXM2` (P12).
fn export_manifest_content(manifest_bytes: &[u8]) -> ExportMemberContentV1 {
    ExportMemberContentV1 {
        digest: export_manifest_digest_v2(manifest_bytes),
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
    generation: u64,
    start: u64,
    rebuilt: &RebuiltExportV1,
    mode_profile: GatewayModeBindingRecordV1,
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

// Public so the Gateway-level tests share its fixtures, as
// `executor::decision_preview::tests` is.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;

#[cfg(all(test, target_os = "linux"))]
#[cfg_attr(coverage_nightly, coverage(off))]
mod consent_tests;
