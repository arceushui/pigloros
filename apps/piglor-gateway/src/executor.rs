//! Dedicated synchronous [`EventStore`] owner.
//!
//! The gateway never holds a synchronous store lock on an async executor
//! worker.  Commands are linearised by one bounded FIFO and executed by one
//! dedicated OS thread.
use crate::{
    authorization::{
        DenialEvidenceBatch, DenialEvidenceReceipt, GatewayAuthorization,
        GatewayAuthorizationDecision, GatewayAuthorizationError,
    },
    consent_read::ConsentHistoryItem,
    host_timelines::HostTimelinesV1,
    AdmittedAction, EventNotice,
};
use pos_core::{
    clock::WallTime,
    event::{Event, EventDraft},
    geo_admission::{GeoLocationAdmissionOutcome, GeoLocationAdmissionRequestV1},
    ids::{EntityId, EventId, TimelineId},
    store::{AppendDedupScope, EventReadBounds, EventStore, PurgeOutcome, SeqRange},
    timeline::Timeline,
    AuthorityErrorV1, AuthorityPersistenceErrorV1, AuthorizationOutcomeV1, ConsentAppendPermit,
    ConsentAuthority, ConsentRevocationReservation, ConsentRevokedV1, CoreError, CorrelationId,
    ErasureHostErrorV1, ErasureProtectedOperationV1, ErasureReferenceV1,
    ForkAdmissionHostCommandV1, ForkAdmissionOperationResultV1, ForkAdmissionRecoveryProofV1,
    ForkAuthenticationPolicyV1, ForkClassifierSourceV1, GatewayRevisionErrorV1,
    GatewayRevisionPortV1, Hash, OwnTracksIngressInputV1, OwnTracksIngressRateKeyV1,
    PersistedAuthorityV1, PipelineCommitReceiptV1, PipelineOutcomeV1, PreparedOwnTracksIngressV1,
    ProposedAction, Seq,
};
#[cfg(test)]
use pos_core::{
    geo_admission::GeoLocationAdmissionStore,
    store::{AppendIdentity, AppendIntent, AppendOrDuplicateOutcome},
    OwnTracksIngressStore,
};
use pos_runtime::{
    ErasureExecutionHostV1, ErasureHostStatusV1, ErasureReadSenderV1, HumanActionAdmissionErrorV1,
    HumanActionReceiptV1, LocationRefusalV1, PersonDataSupportV1, PluginRegistry,
};
use pos_store::{
    ForkAdmissionAuthoritySessionV1, ForkDeliveryClaimOutcomeV1, ForkDeliveryClaimV1,
    ForkDeliveryExecutionV1, ForkDeliveryJournalErrorV1, ForkDeliveryTupleV1,
    ForkEventAuthorityErrorV1, ForkEventPermitIssuerV1,
};
use std::{
    collections::HashMap,
    num::NonZeroUsize,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::sync::{broadcast, mpsc, oneshot, watch, Notify, OwnedSemaphorePermit, Semaphore};

mod action_admission;
// Public so its crate-only items satisfy `unreachable_pub` and
// `clippy::redundant_pub_crate`, as `host_timelines` in lib.rs.
pub mod consent_history;
mod consent_read;
#[cfg(target_os = "linux")]
pub mod counterfactual;

use action_admission::GatewayActionAdmission;
use consent_history::{ConsentCatchUp, ConsentHistoryCommand};
use revocation_command::RevokeConsentCommand;

/// The verified history of the consent Timeline `timeline` as read through
/// `host`.
///
/// # Errors
/// Returns the host's or the verification's refusal.
pub(crate) fn host_consent_history(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    bounds: EventReadBounds,
) -> Result<Vec<crate::consent_read::ConsentHistoryItem>, CoreError> {
    consent_history::host_history(host, timeline, bounds)
}

/// The refusal of a revocation whose grant another revocation already recorded.
pub(crate) const CONSENT_REVOCATION_ALREADY_RECORDED: &str = "consent revocation already recorded";

pub(crate) const QUEUE_CAPACITY: usize = 64;
pub(crate) const RESERVED_WRITE_CAPACITY: usize = 8;
const READ_CAPACITY: usize = QUEUE_CAPACITY - RESERVED_WRITE_CAPACITY;
const READ_BURST: u8 = 8;
const COMMAND_DEADLINE: Duration = Duration::from_secs(5);
pub(crate) const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);
/// The command and shutdown deadline of a harness Gateway, whose disk may be
/// slow: closing a store took 12 s with every `fsync` delayed by 6 s. It stays
/// below the 57 s watchdog of the Air-Gapped non-interference guest.
const HARNESS_DEADLINE: Duration = Duration::from_secs(30);
const OWNTRACKS_RATE_BURST: u8 = 5;
const OWNTRACKS_RATE_KEYS_MAXIMUM: usize = 64;
const OWNTRACKS_RATE_STATE_TTL: Duration = Duration::from_mins(15);

macro_rules! submit {
    ($executor:expr_2021, $build:expr_2021) => {{
        let deadline = Instant::now() + $executor.command_deadline();
        let lifecycle = Arc::new(CommandLifecycle::new());
        let (reply, result) = oneshot::channel();
        match $executor.try_submit($build(reply), deadline, Arc::clone(&lifecycle)) {
            Ok(()) => await_command_result($executor, result, lifecycle, deadline).await,
            Err(error) => Err(error),
        }
    }};
}

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod consent_revocation;
pub mod decision_preview;
pub mod erasure;
pub mod projection;
mod revocation_command;
pub mod scenario_room;
pub mod simulated_action;
pub mod subject_export;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod lifecycle_coverage_tests {
    use super::{
        host_error_to_core, owned_creation_error, worker_loop, worker_loop_with_runtime, Command,
        CommandClass, CommandEnvelope, CommandLifecycle, ExecutorStore, GatewayExecutorStore,
        LifecycleState,
    };
    use pos_core::{CoreError, ErasureHostErrorV1};
    use pos_runtime::ErasureExecutionHostV1;
    use pos_store::{memory::MemoryStore, StoreConfig};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tokio::sync::{mpsc, Notify, Semaphore};

    #[test]
    fn worker_runtime_failure_closes_the_lifecycle_fail_closed() {
        let lifecycle = Arc::new(Mutex::new(LifecycleState::Open));
        let (_sender, mut receiver) = mpsc::channel(1);
        worker_loop_with_runtime(
            &lifecycle,
            Arc::new(Notify::new()),
            &mut receiver,
            ExecutorStore::Generic(Box::new(MemoryStore::new())),
            None,
            None,
            Err(std::io::Error::other("runtime construction failed")),
            false,
        );
        let final_state = *lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(matches!(final_state, LifecycleState::Unhealthy { .. }));
    }

    #[test]
    fn executor_store_reports_payload_free_erasure_status() {
        let generic = ExecutorStore::Generic(Box::new(MemoryStore::new()));
        assert_eq!(
            generic.erasure_status(),
            pos_runtime::ErasureHostStatusV1::Closed
        );
        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let host = ExecutorStore::Host(Box::new(host), None);
        assert_eq!(
            host.erasure_status(),
            pos_runtime::ErasureHostStatusV1::Ready
        );
    }

    #[test]
    fn only_an_unrecorded_timeline_the_fence_cannot_vouch_for_is_not_found() {
        use super::{consent_read::FencedReadErrorV1, page_refusal, StoreExecutorError};
        use pos_core::TimelineId;

        let host = ErasureExecutionHostV1::open_verified_empty(
            StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        );
        let mut host =
            host.unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))));
        let created = host
            .command_sender()
            .and_then(|mut commands| commands.create_timeline("recorded"));
        let recorded = created
            .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
            .id();
        let unrecorded = TimelineId::new();
        let mut refused =
            |timeline, error| page_refusal(&mut host, timeline, FencedReadErrorV1::Host(error));
        assert!(matches!(
            refused(unrecorded, ErasureHostErrorV1::RecoveryUnavailable),
            StoreExecutorError::Store(CoreError::TimelineNotFound(id)) if id == unrecorded
        ));
        assert!(matches!(
            refused(recorded, ErasureHostErrorV1::RecoveryUnavailable),
            StoreExecutorError::Store(CoreError::ErasureContainmentUnavailable)
        ));
        assert!(matches!(
            refused(unrecorded, ErasureHostErrorV1::AccessFrozen),
            StoreExecutorError::Store(CoreError::ErasureAccessFrozen)
        ));
    }

    #[test]
    fn worker_shutdown_exits_after_an_empty_drain() {
        let lifecycle = Arc::new(Mutex::new(LifecycleState::Open));
        let shutdown = Arc::new(Notify::new());
        shutdown.notify_one();
        let (sender, mut receiver) = mpsc::channel(1);
        drop(sender);
        worker_loop(
            &lifecycle,
            shutdown,
            &mut receiver,
            ExecutorStore::Generic(Box::new(MemoryStore::new())),
            None,
            None,
        );
        let final_state = *lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(final_state, LifecycleState::Closed);
    }

    /// The exhaustive oracle of the host error table: a new host error fails
    /// to compile here until it is routed.
    fn oracle_core(error: ErasureHostErrorV1) -> CoreError {
        match error {
            ErasureHostErrorV1::RecoveryUnavailable | ErasureHostErrorV1::StaleGeneration => {
                CoreError::ErasureContainmentUnavailable
            }
            ErasureHostErrorV1::AccessFrozen => CoreError::ErasureAccessFrozen,
            ErasureHostErrorV1::AuthorizationDenied
            | ErasureHostErrorV1::Conflict
            | ErasureHostErrorV1::AdapterFailure => crate::executor::host_command_rejected(),
            ErasureHostErrorV1::ModeBindingStale => CoreError::ModeBindingStale,
        }
    }

    /// The exhaustive successor of each variant, `None` after the last: a new
    /// variant fails to compile here until it joins the walk.
    const fn next_host_error(variant: ErasureHostErrorV1) -> Option<ErasureHostErrorV1> {
        match variant {
            ErasureHostErrorV1::RecoveryUnavailable => Some(ErasureHostErrorV1::AccessFrozen),
            ErasureHostErrorV1::AccessFrozen => Some(ErasureHostErrorV1::StaleGeneration),
            ErasureHostErrorV1::StaleGeneration => Some(ErasureHostErrorV1::AuthorizationDenied),
            ErasureHostErrorV1::AuthorizationDenied => Some(ErasureHostErrorV1::Conflict),
            ErasureHostErrorV1::Conflict => Some(ErasureHostErrorV1::AdapterFailure),
            ErasureHostErrorV1::AdapterFailure => Some(ErasureHostErrorV1::ModeBindingStale),
            ErasureHostErrorV1::ModeBindingStale => None,
        }
    }

    #[test]
    fn every_host_error_routes_through_the_core_table() {
        let mut walked = 0;
        let mut last = ErasureHostErrorV1::RecoveryUnavailable;
        let mut current = Some(ErasureHostErrorV1::RecoveryUnavailable);
        while let Some(variant) = current {
            assert_eq!(variant as usize, walked);
            assert_eq!(
                format!("{:?}", host_error_to_core(variant)),
                format!("{:?}", oracle_core(variant))
            );
            last = variant;
            walked += 1;
            current = next_host_error(variant);
        }
        assert_eq!(walked, ErasureHostErrorV1::COUNT);
        assert_eq!(last as usize, ErasureHostErrorV1::COUNT - 1);
    }

    #[test]
    fn only_a_held_owner_makes_a_refused_creation_temporary() {
        assert_eq!(
            std::mem::discriminant(&owned_creation_error(ErasureHostErrorV1::Conflict)),
            std::mem::discriminant(&CoreError::ErasureContainmentUnavailable),
        );
        assert_eq!(
            std::mem::discriminant(&owned_creation_error(ErasureHostErrorV1::AdapterFailure)),
            std::mem::discriminant(&CoreError::Storage(String::new())),
        );
    }

    #[test]
    fn test_gate_binding_and_host_error_mapping_cover_every_variant(
    ) -> Result<(), ErasureHostErrorV1> {
        let host = ErasureExecutionHostV1::open_verified_empty(
            pos_store::StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )?;
        for mut store in [
            ExecutorStore::Host(Box::new(host), None),
            ExecutorStore::Generic(Box::new(MemoryStore::new())),
            ExecutorStore::Gateway(GatewayExecutorStore::GeoLocation(Box::new(
                MemoryStore::new(),
            ))),
            ExecutorStore::Gateway(GatewayExecutorStore::OwnTracks(
                Box::new(MemoryStore::new()),
            )),
        ] {
            store.bind_test_erasure_gate();
        }

        assert_eq!(
            std::mem::discriminant(&host_error_to_core(ErasureHostErrorV1::AccessFrozen)),
            std::mem::discriminant(&CoreError::ErasureAccessFrozen),
        );
        for error in [
            ErasureHostErrorV1::RecoveryUnavailable,
            ErasureHostErrorV1::StaleGeneration,
        ] {
            assert_eq!(
                std::mem::discriminant(&host_error_to_core(error)),
                std::mem::discriminant(&CoreError::ErasureContainmentUnavailable),
            );
        }
        for error in [
            ErasureHostErrorV1::AuthorizationDenied,
            ErasureHostErrorV1::Conflict,
            ErasureHostErrorV1::AdapterFailure,
        ] {
            assert_eq!(
                std::mem::discriminant(&host_error_to_core(error)),
                std::mem::discriminant(&CoreError::Storage(String::new())),
            );
        }
        assert_eq!(
            std::mem::discriminant(&host_error_to_core(ErasureHostErrorV1::ModeBindingStale)),
            std::mem::discriminant(&CoreError::ModeBindingStale),
        );

        assert!(pos_core::ErasureRecoveryLimitsV1::new(0, 1, 1).is_err());
        Ok(())
    }

    #[test]
    fn geographic_only_store_rejects_owntracks_capability() {
        let mut store = GatewayExecutorStore::GeoLocation(Box::new(MemoryStore::new()));
        let result = store.prepare_owntracks_ingress(pos_core::OwnTracksIngressInputV1::new(
            [0; 32],
            [1; 32],
            [2; 32],
            [3; 32],
            pos_core::CanonicalBytes::from_static(b"payload"),
        ));
        assert!(result.is_err());
    }

    #[test]
    fn worker_draining_processes_already_queued_work() {
        let lifecycle = Arc::new(Mutex::new(LifecycleState::Open));
        let (sender, mut receiver) = mpsc::channel(1);
        let (reply, _result) = tokio::sync::oneshot::channel();
        let global_permit = Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .unwrap_or_else(|_| std::panic::resume_unwind(Box::new("permit unavailable")));
        sender
            .try_send(CommandEnvelope {
                deadline: Instant::now() + Duration::from_secs(1),
                lifecycle: Arc::new(CommandLifecycle::new()),
                class: CommandClass::Write,
                admission_ordinal: 0,
                global_permit,
                read_permit: None,
                command: Command::Create {
                    owner: None,
                    name: "draining-queued-work".to_owned(),
                    reply,
                },
            })
            .unwrap_or_else(|_| std::panic::resume_unwind(Box::new("queue unavailable")));
        drop(sender);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|_| std::panic::resume_unwind(Box::new("runtime unavailable")));
        worker_loop_with_runtime(
            &lifecycle,
            Arc::new(Notify::new()),
            &mut receiver,
            ExecutorStore::Generic(Box::new(MemoryStore::new())),
            None,
            None,
            Ok(runtime),
            true,
        );
        let final_state = *lifecycle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(final_state, LifecycleState::Closed);
    }
}

/// Caller-supplied identity and cursor of one human action request.
///
/// The idempotency key is kept only as a digest. Without a key the request is
/// one fresh attempt that is never recognized as a retry. Without a cursor the
/// host binds the Logical Head it reads inside the same command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ActionAttemptRequest {
    idempotency_key: Option<Hash>,
    observed_through: Option<Seq>,
}

impl ActionAttemptRequest {
    pub(crate) fn new(idempotency_key: Option<&str>, observed_through: Option<u64>) -> Self {
        Self {
            idempotency_key: idempotency_key.map(action_admission::caller_key_digest),
            observed_through: observed_through.map(Seq::from_u64),
        }
    }
}

pub(crate) struct AuthorizedActionContext {
    authorization: Arc<GatewayAuthorization>,
    decision: GatewayAuthorizationDecision,
    bus: broadcast::Sender<EventNotice>,
    /// The clock the commit fence re-authorizes at.
    clock: fn() -> WallTime,
    /// The current trust policy refuses the route's live row, so only an
    /// exact retry is answered.
    live_refused: bool,
}

impl AuthorizedActionContext {
    pub(crate) const fn new(
        authorization: Arc<GatewayAuthorization>,
        decision: GatewayAuthorizationDecision,
        bus: broadcast::Sender<EventNotice>,
    ) -> Self {
        Self {
            authorization,
            decision,
            bus,
            clock: WallTime::now,
            live_refused: false,
        }
    }

    /// This context with the verdict of the route's live row.
    pub(crate) const fn with_live_refused(mut self, live_refused: bool) -> Self {
        self.live_refused = live_refused;
        self
    }

    /// This context with `clock` as the commit fence's clock.
    pub(crate) const fn with_clock(mut self, clock: fn() -> WallTime) -> Self {
        self.clock = clock;
        self
    }
}

/// One authorized human action awaiting host admission on the store worker.
struct ActionCommand {
    timeline: TimelineId,
    registry: Arc<PluginRegistry>,
    proposal: ProposedAction,
    authorized: AuthorizedActionContext,
    attempt: ActionAttemptRequest,
    maximum: u64,
    reply:
        oneshot::Sender<Result<(AdmittedAction, GatewayAuthorizationDecision), ActionCommandError>>,
}

impl ActionCommand {
    fn expire(self) {
        drop(self.reply.send(Err(ActionCommandError::Executor(
            StoreExecutorError::DeadlineExceeded,
        ))));
    }

    fn execute(self, state: &mut ExecutorState) {
        execute_admit_action_command(
            state,
            &ActionCommandContext {
                timeline: self.timeline,
                registry: self.registry.as_ref(),
                proposal: &self.proposal,
                authorization: self.authorized.authorization.as_ref(),
                decision: &self.authorized.decision,
                bus: &self.authorized.bus,
                attempt: self.attempt,
                maximum: self.maximum,
                clock: self.authorized.clock,
                live_refused: self.authorized.live_refused,
            },
            self.reply,
        );
    }
}

/// A boxed Write-class worker command that owns its execution and expiry.
///
/// Rare, larger commands share one `Command` variant through this seam, so
/// the worker's exhaustive dispatch does not grow with each of them.
trait WorkerCommandV1: Send {
    /// Execute on the store worker after the command's execution claim.
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState);

    /// Reply that the command expired unexecuted.
    fn expire_unrun(self: Box<Self>);
}

impl WorkerCommandV1 for ActionCommand {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        (*self).execute(state);
    }

    fn expire_unrun(self: Box<Self>) {
        (*self).expire();
    }
}

enum Command {
    PrepareOwnTracksIngress {
        basic_handle: [u8; 32],
        basic_secret: [u8; 32],
        payload: pos_core::CanonicalBytes,
        reply: oneshot::Sender<Result<PreparedOwnTracksIngressOutcome, StoreExecutorError>>,
    },
    AdmitGeoLocation {
        request: GeoLocationAdmissionRequestV1,
        reply: oneshot::Sender<Result<GeoLocationAdmissionOutcome, StoreExecutorError>>,
    },
    Purge {
        limit: NonZeroUsize,
        reply: oneshot::Sender<Result<PurgeOutcome, StoreExecutorError>>,
    },
    RemoveAppendIdentitiesBounded {
        scope: AppendDedupScope,
        limit: NonZeroUsize,
        reply: oneshot::Sender<Result<PurgeOutcome, StoreExecutorError>>,
    },
    PendingAppendIdentityCleanup {
        reply: oneshot::Sender<Result<Option<AppendDedupScope>, StoreExecutorError>>,
    },
    /// Count client root Timelines; the host roots `host_roots` are left
    /// out of the count.
    RootCount {
        maximum: usize,
        host_roots: Vec<TimelineId>,
        reply: oneshot::Sender<Result<usize, StoreExecutorError>>,
    },
    /// Create a root Timeline, owned by `owner` when one is given.
    Create {
        name: String,
        owner: Option<EntityId>,
        reply: oneshot::Sender<Result<Timeline, StoreExecutorError>>,
    },
    Read {
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
        expected_generation: Option<ErasureReferenceV1>,
        reply: oneshot::Sender<Result<ProtectedReadPage, StoreExecutorError>>,
    },
    Append {
        timeline: TimelineId,
        drafts: Vec<EventDraft>,
        maximum: Option<u64>,
        reply: oneshot::Sender<Result<Vec<Event>, StoreExecutorError>>,
    },
    /// A boxed Write-class command that owns its execution and expiry.
    Action(Box<dyn WorkerCommandV1>),
    /// A boxed Read-class command that owns its execution and expiry.
    ReadAction(Box<dyn WorkerCommandV1>),
    #[cfg(test)]
    AppendIdentified {
        timeline: TimelineId,
        identity: AppendIdentity,
        intent: AppendIntent,
        maximum: u64,
        reply: oneshot::Sender<Result<Option<AppendOrDuplicateOutcome>, StoreExecutorError>>,
    },
    #[cfg(test)]
    GetTimeline {
        timeline: TimelineId,
        reply: oneshot::Sender<Result<Option<Timeline>, StoreExecutorError>>,
    },
    ProtectedLogicalHead {
        timeline: TimelineId,
        reply: oneshot::Sender<Result<Seq, StoreExecutorError>>,
    },
    ErasureStatus {
        reply: oneshot::Sender<Result<ErasureHostStatusV1, StoreExecutorError>>,
    },
    #[cfg(test)]
    Panic {
        reply: oneshot::Sender<Result<(), StoreExecutorError>>,
    },
    #[cfg(test)]
    PanicRead {
        reply: oneshot::Sender<Result<(), StoreExecutorError>>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommandClass {
    Read,
    Write,
}

impl Command {
    const fn class(&self) -> CommandClass {
        if self.is_read() {
            CommandClass::Read
        } else {
            CommandClass::Write
        }
    }

    const fn is_read(&self) -> bool {
        match self {
            Self::RootCount { .. }
            | Self::Read { .. }
            | Self::ReadAction(_)
            | Self::ProtectedLogicalHead { .. }
            | Self::ErasureStatus { .. } => true,
            #[cfg(test)]
            Self::GetTimeline { .. } | Self::PanicRead { .. } => true,
            _ => false,
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SchedulerTrace {
    Admitted {
        ordinal: u64,
        class: CommandClass,
    },
    DrainCompleted {
        pending: usize,
        disconnected: bool,
    },
    Selected {
        ordinal: u64,
        class: CommandClass,
        reads_since_write: u8,
    },
}

#[cfg(test)]
struct SchedulerObserver {
    trace: std::sync::mpsc::SyncSender<SchedulerTrace>,
    gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
impl SchedulerObserver {
    fn new(capacity: usize) -> (Arc<Self>, std::sync::mpsc::Receiver<SchedulerTrace>) {
        let (trace, records) = std::sync::mpsc::sync_channel(capacity);
        (
            Arc::new(Self {
                trace,
                gate: Mutex::new(None),
            }),
            records,
        )
    }

    fn install_gate(&self, gate: std::sync::mpsc::Receiver<()>) {
        let mut current = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *current = Some(gate);
    }

    fn record(&self, record: SchedulerTrace) {
        assert!(
            self.trace.try_send(record).is_ok(),
            "scheduler trace receiver accepts every expected record"
        );
    }

    fn admitted(&self, ordinal: u64, class: CommandClass) {
        self.record(SchedulerTrace::Admitted { ordinal, class });
    }

    fn drain_completed(&self, pending: usize, disconnected: bool) {
        self.record(SchedulerTrace::DrainCompleted {
            pending,
            disconnected,
        });
        let gate = self
            .gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(gate) = gate {
            assert!(
                gate.recv().is_ok(),
                "scheduler controller releases the worker"
            );
        }
    }

    fn selected(&self, ordinal: u64, class: CommandClass, reads_since_write: u8) {
        self.record(SchedulerTrace::Selected {
            ordinal,
            class,
            reads_since_write,
        });
    }
}

#[cfg(test)]
trait GeoLocationGatewayStore: EventStore + GeoLocationAdmissionStore {}

#[cfg(test)]
impl<T> GeoLocationGatewayStore for T where T: EventStore + GeoLocationAdmissionStore {}

#[cfg(test)]
trait OwnTracksGatewayStore: EventStore + GeoLocationAdmissionStore + OwnTracksIngressStore {}

#[cfg(test)]
impl<T> OwnTracksGatewayStore for T where
    T: EventStore + GeoLocationAdmissionStore + OwnTracksIngressStore
{
}

#[cfg(test)]
enum GatewayExecutorStore {
    GeoLocation(Box<dyn GeoLocationGatewayStore>),
    OwnTracks(Box<dyn OwnTracksGatewayStore>),
}

#[cfg(test)]
impl GatewayExecutorStore {
    fn event_store(&mut self) -> &mut dyn EventStore {
        match self {
            Self::GeoLocation(store) => store.as_mut(),
            Self::OwnTracks(store) => store.as_mut(),
        }
    }

    fn protected_logical_head(&self, timeline: TimelineId) -> Result<Seq, CoreError> {
        match self {
            Self::GeoLocation(store) => store.protected_logical_head(timeline),
            Self::OwnTracks(store) => store.protected_logical_head(timeline),
        }
    }

    fn location_writer_head(
        &mut self,
        timeline: TimelineId,
        subject: EntityId,
    ) -> Result<Seq, CoreError> {
        match self {
            Self::GeoLocation(store) => store.location_writer_head(timeline, subject),
            Self::OwnTracks(store) => store.location_writer_head(timeline, subject),
        }
    }

    fn admit_geo_location(
        &mut self,
        request: GeoLocationAdmissionRequestV1,
    ) -> Result<GeoLocationAdmissionOutcome, CoreError> {
        match self {
            Self::GeoLocation(store) => store.admit_geo_location(request),
            Self::OwnTracks(store) => store.admit_geo_location(request),
        }
    }

    fn prepare_owntracks_ingress(
        &mut self,
        input: OwnTracksIngressInputV1,
    ) -> Result<PreparedOwnTracksIngressV1, CoreError> {
        match self {
            Self::GeoLocation(_) => Err(CoreError::GeographicAdmissionUnavailable),
            Self::OwnTracks(store) => store.prepare_owntracks_ingress(input),
        }
    }
}

enum ExecutorStore {
    /// The one erasure host and, for the local Fork-admission Gateway, its
    /// private ADR-109 revision 9 Fork-admission slot.
    Host(
        Box<ErasureExecutionHostV1>,
        Option<Box<ForkAdmissionSlotV1>>,
    ),
    #[cfg(test)]
    Generic(Box<dyn EventStore>),
    #[cfg(test)]
    Gateway(GatewayExecutorStore),
}

impl ExecutorStore {
    /// The host and Fork-admission slot of a local Fork-admission Gateway.
    fn fork_admission_target(
        &mut self,
    ) -> Option<(&mut ErasureExecutionHostV1, &ForkAdmissionSlotV1)> {
        match self {
            Self::Host(host, slot) => slot.as_deref().map(|slot| (host.as_mut(), slot)),
            #[cfg(test)]
            Self::Generic(_) | Self::Gateway(_) => None,
        }
    }

    fn erasure_status(&self) -> ErasureHostStatusV1 {
        match self {
            Self::Host(host, _) => host.status(),
            #[cfg(test)]
            // Test-only compatibility stores do not own an
            // `ErasureExecutionHostV1`, so they must not claim recovered
            // readiness.  Their event-store gate is intentionally permissive
            // for unrelated Gateway tests, but that is not recovery evidence.
            Self::Generic(_) | Self::Gateway(_) => ErasureHostStatusV1::Closed,
        }
    }
}

impl ExecutorStore {
    /// What this store does with a person's data. The test-only stores are
    /// in memory.
    fn person_data_support(&mut self) -> PersonDataSupportV1 {
        match self {
            Self::Host(host, _) => host.person_data_support(),
            #[cfg(test)]
            Self::Generic(_) | Self::Gateway(_) => PersonDataSupportV1::InMemory,
        }
    }

    #[cfg(test)]
    fn bind_test_erasure_gate(&mut self) {
        match self {
            Self::Host(..) => {}
            Self::Generic(store) => {
                drop(store.bind_erasure_gate(Arc::new(
                    pos_core::ErasureContainmentGateV1::new_test_open(),
                )));
            }
            Self::Gateway(store) => {
                drop(store.event_store().bind_erasure_gate(Arc::new(
                    pos_core::ErasureContainmentGateV1::new_test_open(),
                )));
            }
        }
    }

    fn execute<T>(
        &mut self,
        host_operation: impl FnOnce(&mut ErasureExecutionHostV1) -> Result<T, ErasureHostErrorV1>,
        store_operation: impl FnOnce(&mut dyn EventStore) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        self.execute_mapped(host_operation, store_operation, host_error_to_core)
    }

    /// [`Self::execute`] for a host read inside the fenced consent snapshot.
    fn execute_fenced<T>(
        &mut self,
        host_operation: impl FnOnce(&mut ErasureExecutionHostV1) -> consent_read::FencedReadV1<T>,
        store_operation: impl FnOnce(&mut dyn EventStore) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        self.execute_mapped(host_operation, store_operation, consent_read::core_error)
    }

    fn execute_mapped<T, E>(
        &mut self,
        host_operation: impl FnOnce(&mut ErasureExecutionHostV1) -> Result<T, E>,
        store_operation: impl FnOnce(&mut dyn EventStore) -> Result<T, CoreError>,
        host_error: impl FnOnce(E) -> CoreError,
    ) -> Result<T, CoreError> {
        #[cfg(not(test))]
        let _ = store_operation;
        match self {
            Self::Host(host, _) => host_operation(host).map_err(host_error),
            #[cfg(test)]
            Self::Generic(store) => store_operation(store.as_mut()),
            #[cfg(test)]
            Self::Gateway(store) => store_operation(store.event_store()),
        }
    }

    fn protected_logical_head(&mut self, timeline: TimelineId) -> Result<Seq, CoreError> {
        match self {
            Self::Host(host, _) => host
                .read_fenced(|sender| sender.protected_logical_head(timeline))
                .map_err(consent_read::core_error),
            #[cfg(test)]
            Self::Generic(store) => store.logical_head(timeline),
            #[cfg(test)]
            Self::Gateway(store) => store.protected_logical_head(timeline),
        }
    }

    fn location_writer_head(
        &mut self,
        timeline: TimelineId,
        subject: EntityId,
    ) -> Result<Seq, CoreError> {
        match self {
            Self::Host(host, _) => location_result(
                host.read_fenced(|sender| sender.location_writer_head(timeline, subject)),
                consent_read::core_error,
            ),
            #[cfg(test)]
            Self::Generic(_) => Err(CoreError::GeographicAdmissionUnavailable),
            #[cfg(test)]
            Self::Gateway(store) => store.location_writer_head(timeline, subject),
        }
    }

    fn prepare_owntracks_ingress(
        &mut self,
        input: OwnTracksIngressInputV1,
    ) -> Result<PreparedOwnTracksIngressV1, CoreError> {
        match self {
            Self::Host(host, _) => location_result(
                host.command_sender()
                    .and_then(|mut sender| sender.prepare_owntracks_ingress(input)),
                host_error_to_core,
            ),
            #[cfg(test)]
            Self::Generic(_) => Err(CoreError::GeographicAdmissionUnavailable),
            #[cfg(test)]
            Self::Gateway(store) => store.prepare_owntracks_ingress(input),
        }
    }

    fn admit_geo_location(
        &mut self,
        request: GeoLocationAdmissionRequestV1,
    ) -> Result<GeoLocationAdmissionOutcome, CoreError> {
        match self {
            Self::Host(host, _) => location_result(
                host.command_sender()
                    .and_then(|mut sender| sender.admit_geo_location(request)),
                host_error_to_core,
            ),
            #[cfg(test)]
            Self::Generic(_) => Err(CoreError::GeographicAdmissionUnavailable),
            #[cfg(test)]
            Self::Gateway(store) => store.admit_geo_location(request),
        }
    }
}

/// The store error of each erasure host error, indexed by its stable code
/// (`ErasureHostErrorV1::code`). The oracle test
/// `every_host_error_routes_through_the_core_table` fails to compile until a
/// new host error is routed here.
const HOST_ERROR_TO_CORE: [fn() -> CoreError; ErasureHostErrorV1::COUNT] = [
    host_containment_unavailable,
    || CoreError::ErasureAccessFrozen,
    host_containment_unavailable,
    host_command_rejected,
    host_command_rejected,
    host_command_rejected,
    || CoreError::ModeBindingStale,
];

const _: () = assert!(HOST_ERROR_TO_CORE.len() == ErasureHostErrorV1::COUNT);

/// The store error of `error`; a host error past the table fails closed as
/// unavailable containment.
fn host_error_to_core(error: ErasureHostErrorV1) -> CoreError {
    HOST_ERROR_TO_CORE
        .get(error as usize)
        .copied()
        .unwrap_or(host_containment_unavailable)()
}

/// The store result of a host location command: a refusal keeps the store's
/// own error, apart from every host failure.
fn location_result<T, E>(
    answer: Result<Result<T, LocationRefusalV1>, E>,
    failure: impl FnOnce(E) -> CoreError,
) -> Result<T, CoreError> {
    answer
        .map_err(failure)
        .and_then(|answer| answer.map_err(refusal_error))
}

/// The store's own error for a final refusal.
const fn refusal_error(refusal: LocationRefusalV1) -> CoreError {
    match refusal {
        LocationRefusalV1::Unauthenticated => CoreError::GeographicAdmissionAuthenticationFailed,
        LocationRefusalV1::NotPermitted => CoreError::GeographicAdmissionValidationFailed,
    }
}

const fn host_containment_unavailable() -> CoreError {
    CoreError::ErasureContainmentUnavailable
}

/// The store error of a refused Timeline creation. `Conflict` is an erasure
/// that holds the owner, which is temporary.
fn owned_creation_error(error: ErasureHostErrorV1) -> CoreError {
    if error == ErasureHostErrorV1::Conflict {
        host_containment_unavailable()
    } else {
        host_error_to_core(error)
    }
}

fn host_command_rejected() -> CoreError {
    CoreError::Storage("erasure host command rejected".to_owned())
}

/// Closes `host` when `bound` is a refusal, and otherwise boxes it with the
/// bound value.
fn close_on_refusal<T>(
    host: ErasureExecutionHostV1,
    bound: Result<T, ErasureHostErrorV1>,
) -> Result<(Box<ErasureExecutionHostV1>, T), ErasureHostErrorV1> {
    match bound {
        Ok(value) => Ok((Box::new(host), value)),
        Err(refused) => {
            let _closed = host.close();
            Err(refused)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PreparedOwnTracksIngressOutcome {
    Prepared(Box<PreparedOwnTracksIngressV1>),
    RateLimited,
}

struct OwnTracksRateLimiter {
    buckets: HashMap<OwnTracksIngressRateKeyV1, OwnTracksTokenBucket>,
}

struct OwnTracksTokenBucket {
    tokens: u8,
    last_refill: Instant,
}

impl OwnTracksRateLimiter {
    fn allow(&mut self, key: OwnTracksIngressRateKeyV1) -> bool {
        let now = Instant::now();
        self.buckets
            .retain(|_, bucket| now.duration_since(bucket.last_refill) < OWNTRACKS_RATE_STATE_TTL);
        if !self.buckets.contains_key(&key) && self.buckets.len() == OWNTRACKS_RATE_KEYS_MAXIMUM {
            if let Some(oldest) = self
                .buckets
                .iter()
                .min_by_key(|(_, bucket)| bucket.last_refill)
                .map(|(key, _)| *key)
            {
                self.buckets.remove(&oldest);
            }
        }
        let bucket = self.buckets.entry(key).or_insert(OwnTracksTokenBucket {
            tokens: OWNTRACKS_RATE_BURST,
            last_refill: now,
        });
        let replenished = u8::try_from(
            now.duration_since(bucket.last_refill)
                .as_secs()
                .min(u64::from(OWNTRACKS_RATE_BURST)),
        )
        .unwrap_or(OWNTRACKS_RATE_BURST);
        if replenished != 0 {
            bucket.tokens = bucket
                .tokens
                .saturating_add(replenished)
                .min(OWNTRACKS_RATE_BURST);
            bucket.last_refill += Duration::from_secs(u64::from(replenished));
        }
        if bucket.tokens == 0 {
            return false;
        }
        bucket.tokens -= 1;
        true
    }
}

struct ExecutorState {
    store: ExecutorStore,
    owntracks_owner_key: Option<[u8; 32]>,
    owntracks_rate_limiter: OwnTracksRateLimiter,
}

#[derive(Debug)]
pub(crate) enum StoreExecutorError {
    Saturated,
    Closed,
    DeadlineExceeded,
    Unhealthy,
    StaleGeneration,
    Store(CoreError),
}

#[derive(Debug)]
pub(crate) struct ProtectedReadPage {
    pub(crate) events: Vec<Event>,
    pub(crate) generation: Option<ErasureReferenceV1>,
}

#[derive(Debug)]
pub(crate) enum ActionCommandError {
    Executor(StoreExecutorError),
    Authorization(GatewayAuthorizationError),
    Admission(HumanActionAdmissionErrorV1),
    Unadmitted(UnadmittedActionV1),
}

/// Why a command is refused before any admission.
#[derive(Clone, Copy, Debug)]
pub(crate) enum UnadmittedActionV1 {
    /// The current trust policy refuses the route's live row and the request
    /// is no exact retry.
    LiveRowRefused,
    /// A test store has no host-owned admission port, so no human action can
    /// commit through it.
    #[cfg(test)]
    NoAdmissionPort,
}

impl ActionCommandError {
    /// The action path cannot answer now: receipt maintenance holds
    /// admission, or the committed Event its receipt names could not be read.
    /// The action may still have committed, so an identical retry resolves
    /// it.
    ///
    /// It borrows the admission's host-contract failure with its `Incomplete`
    /// payload only because that failure is already answered as a retryable
    /// `503`; nothing else depends on the choice, and the payload does not say
    /// the pipeline contract was incomplete.
    pub(crate) const fn unavailable() -> Self {
        Self::Admission(HumanActionAdmissionErrorV1::HostContract(
            pos_core::PipelineContractErrorV1::Incomplete,
        ))
    }
}

struct ActionCommandContext<'a> {
    timeline: TimelineId,
    registry: &'a PluginRegistry,
    proposal: &'a ProposedAction,
    authorization: &'a GatewayAuthorization,
    decision: &'a GatewayAuthorizationDecision,
    bus: &'a broadcast::Sender<EventNotice>,
    attempt: ActionAttemptRequest,
    maximum: u64,
    clock: fn() -> WallTime,
    live_refused: bool,
}

impl From<StoreExecutorError> for ActionCommandError {
    fn from(error: StoreExecutorError) -> Self {
        Self::Executor(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LifecycleState {
    Open,
    Draining,
    Closed,
    Unhealthy { retryable_shutdown: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinOutcome {
    Succeeded,
    Panicked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum CommandPhase {
    Queued = 0,
    Started = 1,
    Expired = 2,
}

enum ExecutionClaim {
    Claimed,
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StartOutcome {
    Started,
    AlreadyStarted,
}

struct CommandLifecycle {
    phase: AtomicU8,
}

impl CommandLifecycle {
    const fn new() -> Self {
        Self {
            phase: AtomicU8::new(CommandPhase::Queued as u8),
        }
    }

    fn start(&self) -> StartOutcome {
        match self.phase.compare_exchange(
            CommandPhase::Queued as u8,
            CommandPhase::Started as u8,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => StartOutcome::Started,
            Err(_) => StartOutcome::AlreadyStarted,
        }
    }

    fn claim_for_execution(&self, deadline: Instant) -> ExecutionClaim {
        match self.start() {
            StartOutcome::Started => {}
            StartOutcome::AlreadyStarted => return ExecutionClaim::Expired,
        }
        if Instant::now() >= deadline {
            let _transition = self.phase.compare_exchange(
                CommandPhase::Started as u8,
                CommandPhase::Expired as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            return ExecutionClaim::Expired;
        }
        ExecutionClaim::Claimed
    }

    fn expire_if_queued(&self) -> bool {
        self.phase
            .compare_exchange(
                CommandPhase::Queued as u8,
                CommandPhase::Expired as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod command_lifecycle_tests {
    use super::{CommandLifecycle, ExecutionClaim, StartOutcome};
    use std::time::{Duration, Instant};

    #[test]
    fn first_execution_claim_is_owned_and_later_claims_expire() {
        let lifecycle = CommandLifecycle::new();
        let deadline = Instant::now() + Duration::from_secs(1);

        assert!(matches!(
            lifecycle.claim_for_execution(deadline),
            ExecutionClaim::Claimed
        ));
        assert!(matches!(
            lifecycle.claim_for_execution(deadline),
            ExecutionClaim::Expired
        ));
    }

    #[test]
    fn lifecycle_start_has_one_owner() {
        let lifecycle = CommandLifecycle::new();

        assert_eq!(lifecycle.start(), StartOutcome::Started);
        assert_eq!(lifecycle.start(), StartOutcome::AlreadyStarted);
    }
}

struct ExecutorControl {
    tx: mpsc::Sender<CommandEnvelope>,
    global_budget: Arc<Semaphore>,
    read_budget: Arc<Semaphore>,
    next_admission_ordinal: Mutex<u64>,
    #[cfg(test)]
    observer: Option<Arc<SchedulerObserver>>,
    state: Arc<Mutex<LifecycleState>>,
    shutdown: Arc<Notify>,
    join: Mutex<Option<JoinHandle<()>>>,
    join_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    join_completion: watch::Sender<Option<JoinOutcome>>,
    command_deadline: Duration,
    shutdown_deadline: Duration,
    /// The host Timelines of the owned store, read before the worker took
    /// the host.
    host_timelines: HostTimelinesV1,
    /// What the owned store does with a person's data, read at the same time.
    person_data: PersonDataSupportV1,
}

pub(crate) struct CommandEnvelope {
    deadline: Instant,
    lifecycle: Arc<CommandLifecycle>,
    class: CommandClass,
    admission_ordinal: u64,
    global_permit: OwnedSemaphorePermit,
    read_permit: Option<OwnedSemaphorePermit>,
    command: Command,
}

#[derive(Clone)]
pub(crate) struct StoreExecutor {
    control: Arc<ExecutorControl>,
}

/// A handle that does not keep its executor alive: a background task holds
/// it so that a Gateway dropped without a shutdown releases the worker's
/// command channel instead of waiting on the task.
#[derive(Clone)]
pub(crate) struct WeakStoreExecutor {
    control: std::sync::Weak<ExecutorControl>,
}

impl WeakStoreExecutor {
    /// The executor, while any strong handle still owns it.
    pub(crate) fn upgrade(&self) -> Option<StoreExecutor> {
        self.control
            .upgrade()
            .map(|control| StoreExecutor { control })
    }
}

impl StoreExecutor {
    /// A handle that does not keep this executor alive.
    pub(crate) fn downgrade(&self) -> WeakStoreExecutor {
        WeakStoreExecutor {
            control: Arc::downgrade(&self.control),
        }
    }

    #[cfg(test)]
    pub(crate) fn new(mut store: Box<dyn EventStore>) -> Self {
        drop(
            store.bind_erasure_gate(Arc::new(pos_core::ErasureContainmentGateV1::new_test_open())),
        );
        Self::spawn(
            ExecutorStore::Generic(store),
            None,
            HostTimelinesV1::new(None),
        )
    }

    #[cfg(test)]
    pub(crate) fn new_with_consent_authority(
        mut store: Box<dyn EventStore>,
        permit: ConsentAppendPermit,
    ) -> Self {
        drop(store.bind_consent_authority(permit));
        Self::spawn(
            ExecutorStore::Generic(store),
            None,
            HostTimelinesV1::new(None),
        )
    }

    pub(crate) fn new_with_erasure_host(
        host: ErasureExecutionHostV1,
        permit: ConsentAppendPermit,
    ) -> Result<Self, CoreError> {
        Self::new_with_host_deadlines(host, permit, COMMAND_DEADLINE, SHUTDOWN_DEADLINE)
    }

    /// [`Self::new_with_erasure_host`] for a harness, with [`HARNESS_DEADLINE`].
    pub(crate) fn new_with_harness_host(
        host: ErasureExecutionHostV1,
        permit: ConsentAppendPermit,
    ) -> Result<Self, CoreError> {
        Self::new_with_host_deadlines(host, permit, HARNESS_DEADLINE, HARNESS_DEADLINE)
    }

    fn new_with_host_deadlines(
        host: ErasureExecutionHostV1,
        permit: ConsentAppendPermit,
        command_deadline: Duration,
        shutdown_deadline: Duration,
    ) -> Result<Self, CoreError> {
        Self::bind_host(host, permit).map(|(host, host_timelines)| {
            Self::spawn_with_deadlines(
                ExecutorStore::Host(host, None),
                None,
                host_timelines,
                command_deadline,
                shutdown_deadline,
                #[cfg(test)]
                None,
            )
        })
    }

    pub(crate) fn new_with_owntracks_erasure_host(
        host: ErasureExecutionHostV1,
        owner_key: [u8; 32],
        permit: ConsentAppendPermit,
    ) -> Result<Self, CoreError> {
        Self::bind_host(host, permit).map(|(host, host_timelines)| {
            Self::spawn(
                ExecutorStore::Host(host, None),
                Some(owner_key),
                host_timelines,
            )
        })
    }

    /// Bind the Gateway's consent authority to `host` and read its host
    /// Timelines, before the worker takes the host.
    fn bind_host(
        mut host: ErasureExecutionHostV1,
        permit: ConsentAppendPermit,
    ) -> Result<(Box<ErasureExecutionHostV1>, HostTimelinesV1), CoreError> {
        let bound = host
            .bind_consent_authority(permit)
            .and_then(|()| HostTimelinesV1::of_host(&mut host));
        close_on_refusal(host, bound).map_err(host_error_to_core)
    }

    #[cfg(test)]
    pub(crate) fn new_with_geo_location_admission<S>(
        mut store: S,
        permit: ConsentAppendPermit,
    ) -> Self
    where
        S: EventStore + GeoLocationAdmissionStore + 'static,
    {
        drop(store.bind_consent_authority(permit));
        Self::spawn(
            ExecutorStore::Gateway(GatewayExecutorStore::GeoLocation(Box::new(store))),
            None,
            HostTimelinesV1::new(None),
        )
    }

    #[cfg(test)]
    pub(crate) fn new_with_owntracks_ingress<S>(
        mut store: S,
        owner_key: [u8; 32],
        permit: ConsentAppendPermit,
    ) -> Self
    where
        S: EventStore + GeoLocationAdmissionStore + OwnTracksIngressStore + 'static,
    {
        drop(store.bind_consent_authority(permit));
        Self::spawn(
            ExecutorStore::Gateway(GatewayExecutorStore::OwnTracks(Box::new(store))),
            Some(owner_key),
            HostTimelinesV1::new(None),
        )
    }

    fn spawn(
        store: ExecutorStore,
        owntracks_owner_key: Option<[u8; 32]>,
        host_timelines: HostTimelinesV1,
    ) -> Self {
        Self::spawn_with_deadlines(
            store,
            owntracks_owner_key,
            host_timelines,
            COMMAND_DEADLINE,
            SHUTDOWN_DEADLINE,
            #[cfg(test)]
            None,
        )
    }

    #[cfg(test)]
    fn spawn_with_deadlines_for_test(
        mut store: ExecutorStore,
        command_deadline: Duration,
        shutdown_deadline: Duration,
    ) -> Self {
        store.bind_test_erasure_gate();
        Self::spawn_with_deadlines(
            store,
            None,
            HostTimelinesV1::new(None),
            command_deadline,
            shutdown_deadline,
            None,
        )
    }

    #[cfg(test)]
    fn spawn_with_observer_for_test(
        mut store: ExecutorStore,
        observer: Arc<SchedulerObserver>,
    ) -> Self {
        store.bind_test_erasure_gate();
        Self::spawn_with_deadlines(
            store,
            None,
            HostTimelinesV1::new(None),
            Duration::from_secs(1),
            Duration::from_secs(1),
            Some(observer),
        )
    }

    fn spawn_with_deadlines(
        store: ExecutorStore,
        owntracks_owner_key: Option<[u8; 32]>,
        host_timelines: HostTimelinesV1,
        command_deadline: Duration,
        shutdown_deadline: Duration,
        #[cfg(test)] observer: Option<Arc<SchedulerObserver>>,
    ) -> Self {
        let (tx, mut rx) = mpsc::channel(QUEUE_CAPACITY);
        let (join_completion, _join_receiver) = watch::channel(None);
        let mut store = store;
        let person_data = store.person_data_support();
        let control = Arc::new(ExecutorControl {
            tx,
            global_budget: Arc::new(Semaphore::new(QUEUE_CAPACITY)),
            read_budget: Arc::new(Semaphore::new(READ_CAPACITY)),
            next_admission_ordinal: Mutex::new(0),
            #[cfg(test)]
            observer: observer.clone(),
            state: Arc::new(Mutex::new(LifecycleState::Open)),
            shutdown: Arc::new(Notify::new()),
            join: Mutex::new(None),
            join_task: Mutex::new(None),
            join_completion,
            command_deadline,
            shutdown_deadline,
            host_timelines,
            person_data,
        });
        let worker_state = Arc::clone(&control.state);
        let worker_shutdown = Arc::clone(&control.shutdown);
        let worker = thread::Builder::new()
            .name("piglor-store-executor".to_owned())
            .spawn(move || {
                worker_loop(
                    &worker_state,
                    worker_shutdown,
                    &mut rx,
                    store,
                    owntracks_owner_key,
                    #[cfg(test)]
                    observer,
                );
            });
        register_worker(control.as_ref(), worker);
        Self { control }
    }

    #[cfg(test)]
    pub(crate) fn from_sender_for_test(tx: mpsc::Sender<CommandEnvelope>) -> Self {
        Self::from_sender_with_deadlines_for_test(tx, COMMAND_DEADLINE, SHUTDOWN_DEADLINE)
    }

    #[cfg(test)]
    fn from_sender_with_deadlines_for_test(
        tx: mpsc::Sender<CommandEnvelope>,
        command_deadline: Duration,
        shutdown_deadline: Duration,
    ) -> Self {
        let (join_completion, _join_receiver) = watch::channel(None);
        Self {
            control: Arc::new(ExecutorControl {
                tx,
                global_budget: Arc::new(Semaphore::new(QUEUE_CAPACITY)),
                read_budget: Arc::new(Semaphore::new(READ_CAPACITY)),
                next_admission_ordinal: Mutex::new(0),
                observer: None,
                state: Arc::new(Mutex::new(LifecycleState::Open)),
                shutdown: Arc::new(Notify::new()),
                join: Mutex::new(None),
                join_task: Mutex::new(None),
                join_completion,
                command_deadline,
                shutdown_deadline,
                host_timelines: HostTimelinesV1::new(None),
                person_data: PersonDataSupportV1::InMemory,
            }),
        }
    }

    /// This executor's queue and worker with `deadline` as the time one
    /// command may wait before it runs.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn with_command_deadline_for_test(&self, deadline: Duration) -> Self {
        let control = &self.control;
        let (join_completion, _join_receiver) = watch::channel(None);
        Self {
            control: Arc::new(ExecutorControl {
                tx: control.tx.clone(),
                global_budget: Arc::clone(&control.global_budget),
                read_budget: Arc::clone(&control.read_budget),
                next_admission_ordinal: Mutex::new(0),
                observer: None,
                state: Arc::clone(&control.state),
                shutdown: Arc::clone(&control.shutdown),
                join: Mutex::new(None),
                join_task: Mutex::new(None),
                join_completion,
                command_deadline: deadline,
                shutdown_deadline: control.shutdown_deadline,
                host_timelines: control.host_timelines,
                person_data: control.person_data,
            }),
        }
    }

    /// Raise both deadlines of this executor, which no handle shares yet,
    /// above what a stalled runner takes. A command queued
    /// behind a hang, or a shutdown, still ends in an error.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn lift_deadlines_for_test(&mut self) {
        let lifted = Arc::get_mut(&mut self.control).map(|control| {
            control.command_deadline = Duration::from_mins(2);
            control.shutdown_deadline = Duration::from_mins(2);
        });
        assert!(lifted.is_some(), "the executor is already shared");
    }

    fn command_deadline(&self) -> Duration {
        self.control.command_deadline
    }

    /// The command and shutdown deadlines.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn deadlines_for_test(&self) -> (Duration, Duration) {
        (self.command_deadline(), self.control.shutdown_deadline)
    }

    fn current_state(&self) -> LifecycleState {
        match self.control.state.lock() {
            Ok(state) => *state,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    fn reply_closed_error(&self) -> StoreExecutorError {
        if matches!(self.current_state(), LifecycleState::Unhealthy { .. }) {
            StoreExecutorError::Unhealthy
        } else {
            StoreExecutorError::Closed
        }
    }

    fn try_submit(
        &self,
        command: Command,
        deadline: Instant,
        lifecycle: Arc<CommandLifecycle>,
    ) -> Result<(), StoreExecutorError> {
        self.try_submit_with_admission(command, deadline, lifecycle)
            .map(|_| ())
    }

    #[cfg(test)]
    fn try_submit_with_admission_for_test(
        &self,
        command: Command,
        deadline: Instant,
        lifecycle: Arc<CommandLifecycle>,
    ) -> Result<u64, StoreExecutorError> {
        self.try_submit_with_admission(command, deadline, lifecycle)
            .map(|(_, ordinal)| ordinal)
    }

    fn try_submit_with_admission(
        &self,
        command: Command,
        deadline: Instant,
        lifecycle: Arc<CommandLifecycle>,
    ) -> Result<(CommandClass, u64), StoreExecutorError> {
        let class = command.class();
        let admission = {
            let state = match self.control.state.lock() {
                Ok(state) => state,
                Err(poisoned) => poisoned.into_inner(),
            };
            match *state {
                LifecycleState::Open => {}
                LifecycleState::Draining | LifecycleState::Closed => {
                    return Err(StoreExecutorError::Closed)
                }
                LifecycleState::Unhealthy { .. } => return Err(StoreExecutorError::Unhealthy),
            }
            let global_permit = self
                .control
                .global_budget
                .clone()
                .try_acquire_owned()
                .map_err(|_| StoreExecutorError::Saturated)?;
            let read_permit = match class {
                CommandClass::Read => Some(
                    self.control
                        .read_budget
                        .clone()
                        .try_acquire_owned()
                        .map_err(|_| StoreExecutorError::Saturated)?,
                ),
                CommandClass::Write => None,
            };
            let admission_ordinal = match self.control.next_admission_ordinal.lock() {
                Ok(ordinal) => *ordinal,
                Err(poisoned) => *poisoned.into_inner(),
            };
            let next_admission_ordinal = admission_ordinal.checked_add(1).ok_or_else(|| {
                StoreExecutorError::Store(CoreError::Storage(
                    "StoreExecutor admission ordinal overflow".to_owned(),
                ))
            })?;
            let send_result = self.control.tx.try_send(CommandEnvelope {
                deadline,
                lifecycle,
                class,
                admission_ordinal,
                global_permit,
                read_permit,
                command,
            });
            drop(state);
            match send_result {
                Ok(()) => {
                    let mut ordinal = match self.control.next_admission_ordinal.lock() {
                        Ok(ordinal) => ordinal,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    *ordinal = next_admission_ordinal;
                    drop(ordinal);
                    Ok((class, admission_ordinal))
                }
                Err(mpsc::error::TrySendError::Full(_)) => Err(StoreExecutorError::Saturated),
                Err(mpsc::error::TrySendError::Closed(_)) => Err(StoreExecutorError::Closed),
            }
        };
        #[cfg(test)]
        if let Ok((class, ordinal)) = admission {
            if let Some(observer) = &self.control.observer {
                observer.admitted(ordinal, class);
            }
        }
        admission
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.current_state() == LifecycleState::Open
    }

    pub(crate) async fn shutdown(&self) -> Result<(), StoreExecutorError> {
        let deadline = Instant::now() + self.control.shutdown_deadline;
        let notify_worker = {
            let mut state = match self.control.state.lock() {
                Ok(state) => state,
                Err(poisoned) => poisoned.into_inner(),
            };
            let notify_worker = match *state {
                LifecycleState::Open => {
                    *state = LifecycleState::Draining;
                    true
                }
                LifecycleState::Draining => false,
                LifecycleState::Closed => return Err(StoreExecutorError::Closed),
                LifecycleState::Unhealthy { .. } => {
                    if !self.has_join_work() {
                        return Err(StoreExecutorError::Unhealthy);
                    }
                    false
                }
            };
            drop(state);
            notify_worker
        };
        if notify_worker {
            self.control.shutdown.notify_one();
        }

        if !self.ensure_join_task() {
            return Err(self.reply_closed_error());
        }
        match self.wait_for_join(deadline).await {
            Ok(JoinOutcome::Succeeded) => {
                if matches!(
                    self.current_state(),
                    LifecycleState::Unhealthy {
                        retryable_shutdown: false
                    }
                ) {
                    return Err(StoreExecutorError::Unhealthy);
                }
                set_lifecycle_state(self.control.state.as_ref(), LifecycleState::Closed);
            }
            Ok(JoinOutcome::Panicked) => {
                set_lifecycle_state(
                    self.control.state.as_ref(),
                    LifecycleState::Unhealthy {
                        retryable_shutdown: false,
                    },
                );
                return Err(StoreExecutorError::Unhealthy);
            }
            Err(()) => {
                set_lifecycle_state(
                    self.control.state.as_ref(),
                    LifecycleState::Unhealthy {
                        retryable_shutdown: true,
                    },
                );
                return Err(StoreExecutorError::DeadlineExceeded);
            }
        }
        Ok(())
    }

    fn has_join_work(&self) -> bool {
        self.join_outcome().is_some()
            || self.control.join_task.lock().map_or_else(
                |poisoned| poisoned.into_inner().is_some(),
                |join_task| join_task.is_some(),
            )
            || self.control.join.lock().map_or_else(
                |poisoned| poisoned.into_inner().is_some(),
                |join| join.is_some(),
            )
    }

    fn ensure_join_task(&self) -> bool {
        let mut join_task = match self.control.join_task.lock() {
            Ok(join_task) => join_task,
            Err(poisoned) => poisoned.into_inner(),
        };
        if join_task.is_some() {
            return true;
        }
        let join = match self.control.join.lock() {
            Ok(mut join) => join.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        let Some(join) = join else {
            return self.join_outcome().is_some();
        };
        let completion = self.control.join_completion.clone();
        *join_task = Some(tokio::task::spawn_blocking(move || {
            let outcome = if join.join().is_ok() {
                JoinOutcome::Succeeded
            } else {
                JoinOutcome::Panicked
            };
            completion.send_replace(Some(outcome));
        }));
        true
    }

    fn join_outcome(&self) -> Option<JoinOutcome> {
        *self.control.join_completion.borrow()
    }

    async fn wait_for_join(&self, deadline: Instant) -> Result<JoinOutcome, ()> {
        let mut completion = self.control.join_completion.subscribe();
        loop {
            let outcome = *completion.borrow();
            if let Some(outcome) = outcome {
                return Ok(outcome);
            }
            if tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                completion.changed(),
            )
            .await
            .is_err()
            {
                return Err(());
            }
        }
    }

    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn panic_for_test(&self) -> Result<(), StoreExecutorError> {
        let result = submit!(self, |reply| Command::Panic { reply });
        drop(
            tokio::time::timeout(Duration::from_secs(1), async {
                while self.is_ready() {
                    tokio::task::yield_now().await;
                }
            })
            .await,
        );
        result
    }

    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    async fn panic_read_for_test(&self) -> Result<(), StoreExecutorError> {
        let result = submit!(self, |reply| Command::PanicRead { reply });
        drop(
            tokio::time::timeout(Duration::from_secs(1), async {
                while self.is_ready() {
                    tokio::task::yield_now().await;
                }
            })
            .await,
        );
        result
    }

    pub(crate) async fn purge(
        &self,
        limit: NonZeroUsize,
    ) -> Result<PurgeOutcome, StoreExecutorError> {
        submit!(self, |reply| Command::Purge { limit, reply })
    }
    pub(crate) async fn purge_expired_action_receipts(
        &self,
        limit: NonZeroUsize,
    ) -> Result<PurgeOutcome, StoreExecutorError> {
        submit!(self, |reply| Command::Action(Box::new(
            PurgeActionReceiptsCommand { limit, reply }
        )))
    }
    /// Run one Gateway revision operation (#304) on the host's revision port.
    pub(crate) async fn gateway_revision<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut dyn GatewayRevisionPortV1) -> RevisionResultV1<T> + Send + 'static,
    ) -> Result<RevisionResultV1<T>, StoreExecutorError> {
        submit!(self, |reply| Command::Action(Box::new(RevisionCommand {
            operation: Box::new(operation),
            reply
        })))
    }
    /// Durably record one batch of denial evidence in its own store command.
    pub(crate) async fn record_denial_evidence(
        &self,
        authorization: Arc<GatewayAuthorization>,
        batch: DenialEvidenceBatch,
    ) -> Result<DenialEvidenceReceipt, StoreExecutorError> {
        submit!(self, |reply| Command::Action(Box::new(
            DenialEvidenceCommand {
                authorization,
                batch,
                reply
            }
        )))
    }
    /// Load the chain the host store records under `leaf_grant_id`, so the
    /// authorizer can compare it with its pinned chain before a decision.
    pub(crate) async fn load_authority(
        &self,
        leaf_grant_id: Hash,
    ) -> Result<Result<PersistedAuthorityV1, AuthorityPersistenceErrorV1>, StoreExecutorError> {
        submit!(self, |reply| Command::Action(Box::new(
            LoadAuthorityCommand {
                leaf_grant_id,
                reply
            }
        )))
    }
    /// The binding the commit `commit` (a Timeline and sequence) was
    /// produced under, or with no commit the binding the next commit would
    /// be produced under (ADR-134 §5).
    pub(crate) async fn produced_under(
        &self,
        commit: Option<(TimelineId, Seq)>,
    ) -> Result<Option<crate::mode_profile::GatewayProducedUnderV1>, StoreExecutorError> {
        submit!(self, |reply| Command::Action(Box::new(
            ProducedUnderCommand { commit, reply }
        )))
    }

    /// Read the store-wide redaction generation and `world-bodies` Logical
    /// Head and identifiers for `GET /v1/authoring-context`.
    pub(crate) async fn authoring_context_snapshot(
        &self,
    ) -> Result<AuthoringContextStoreSnapshotV1, StoreExecutorError> {
        submit!(self, |reply| Command::Action(Box::new(
            AuthoringContextSnapshotCommand { reply }
        )))
    }
    pub(crate) async fn remove_append_identities_bounded(
        &self,
        scope: AppendDedupScope,
        limit: NonZeroUsize,
    ) -> Result<PurgeOutcome, StoreExecutorError> {
        submit!(self, |reply| Command::RemoveAppendIdentitiesBounded {
            scope,
            limit,
            reply
        })
    }
    pub(crate) async fn pending_append_identity_cleanup(
        &self,
    ) -> Result<Option<AppendDedupScope>, StoreExecutorError> {
        submit!(self, |reply| Command::PendingAppendIdentityCleanup {
            reply
        })
    }
    pub(crate) async fn admit_geo_location(
        &self,
        request: GeoLocationAdmissionRequestV1,
    ) -> Result<GeoLocationAdmissionOutcome, StoreExecutorError> {
        submit!(self, |reply| Command::AdmitGeoLocation { request, reply })
    }
    pub(crate) async fn prepare_owntracks_ingress(
        &self,
        basic_handle: [u8; 32],
        basic_secret: [u8; 32],
        payload: pos_core::CanonicalBytes,
    ) -> Result<PreparedOwnTracksIngressOutcome, StoreExecutorError> {
        submit!(self, |reply| Command::PrepareOwnTracksIngress {
            basic_handle,
            basic_secret,
            payload,
            reply
        })
    }
    /// The host Timelines of the store this executor owns, read when it
    /// took ownership of the host.
    pub(crate) fn host_timelines(&self) -> HostTimelinesV1 {
        self.control.host_timelines
    }

    pub(crate) fn person_data_support(&self) -> PersonDataSupportV1 {
        self.control.person_data
    }
    /// Count the client root Timelines, leaving out the host Timelines.
    pub(crate) async fn root_count(&self, maximum: usize) -> Result<usize, StoreExecutorError> {
        let host_roots = self.host_timelines().roots();
        submit!(self, |reply| Command::RootCount {
            maximum,
            host_roots,
            reply
        })
    }
    pub(crate) async fn create(
        &self,
        name: String,
        owner: Option<EntityId>,
    ) -> Result<Timeline, StoreExecutorError> {
        submit!(self, |reply| Command::Create { name, owner, reply })
    }
    #[cfg(test)]
    pub(crate) async fn read(
        &self,
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
    ) -> Result<Vec<Event>, StoreExecutorError> {
        self.read_page(timeline, range, bounds, None)
            .await
            .map(|page| page.events)
    }
    pub(crate) async fn read_page(
        &self,
        timeline: TimelineId,
        range: SeqRange,
        bounds: EventReadBounds,
        expected_generation: Option<ErasureReferenceV1>,
    ) -> Result<ProtectedReadPage, StoreExecutorError> {
        submit!(self, |reply| Command::Read {
            timeline,
            range,
            bounds,
            expected_generation,
            reply,
        })
    }
    pub(crate) async fn read_consent_catch_up(
        &self,
        timeline: TimelineId,
        bounds: EventReadBounds,
    ) -> Result<ConsentCatchUp, StoreExecutorError> {
        self.consent_catch_up(timeline, bounds, None).await
    }
    pub(crate) async fn read_fenced_consent_catch_up(
        &self,
        timeline: TimelineId,
        bounds: EventReadBounds,
        authority: ConsentAuthority,
    ) -> Result<ConsentCatchUp, StoreExecutorError> {
        self.consent_catch_up(timeline, bounds, Some(authority))
            .await
    }
    async fn consent_catch_up(
        &self,
        timeline: TimelineId,
        bounds: EventReadBounds,
        authority: Option<ConsentAuthority>,
    ) -> Result<ConsentCatchUp, StoreExecutorError> {
        submit!(self, |reply| Command::Action(Box::new(
            ConsentHistoryCommand {
                timeline,
                bounds,
                authority,
                reply
            }
        )))
    }
    pub(crate) async fn read_consent_history(
        &self,
        timeline: TimelineId,
        bounds: EventReadBounds,
    ) -> Result<Vec<ConsentHistoryItem>, StoreExecutorError> {
        self.read_consent_catch_up(timeline, bounds)
            .await
            .and_then(|read| read.ok_or(StoreExecutorError::Store(CoreError::ErasureAccessFrozen)))
    }
    pub(crate) async fn append(
        &self,
        timeline: TimelineId,
        drafts: Vec<EventDraft>,
        maximum: Option<u64>,
    ) -> Result<Vec<Event>, StoreExecutorError> {
        submit!(self, |reply| Command::Append {
            timeline,
            drafts,
            maximum,
            reply,
        })
    }
    pub(crate) async fn admit_action(
        &self,
        timeline: TimelineId,
        registry: Arc<PluginRegistry>,
        proposal: ProposedAction,
        authorized: AuthorizedActionContext,
        attempt: ActionAttemptRequest,
        maximum: u64,
    ) -> Result<(AdmittedAction, GatewayAuthorizationDecision), ActionCommandError> {
        let deadline = Instant::now() + self.command_deadline();
        let lifecycle = Arc::new(CommandLifecycle::new());
        let (reply, result) = oneshot::channel();
        let submission = self.try_submit(
            Command::Action(Box::new(ActionCommand {
                timeline,
                registry,
                proposal,
                authorized,
                attempt,
                maximum,
                reply,
            })),
            deadline,
            Arc::clone(&lifecycle),
        );
        if let Err(error) = submission {
            return Err(ActionCommandError::Executor(error));
        }
        await_command_result(self, result, lifecycle, deadline).await
    }
    pub(crate) async fn revoke_consent(
        &self,
        timeline: TimelineId,
        revocation: (ConsentRevokedV1, Option<CorrelationId>),
        cleanup_scope: AppendDedupScope,
        permit: ConsentAppendPermit,
        reservation: ConsentRevocationReservation,
        authority: ConsentAuthority,
    ) -> Result<Event, StoreExecutorError> {
        submit!(self, |reply| Command::Action(Box::new(
            RevokeConsentCommand {
                timeline,
                revocation,
                cleanup_scope,
                permit,
                reservation,
                authority,
                reply,
            }
        )))
    }
    #[cfg(test)]
    pub(crate) async fn timeline(
        &self,
        timeline: TimelineId,
    ) -> Result<Option<Timeline>, StoreExecutorError> {
        submit!(self, |reply| Command::GetTimeline { timeline, reply })
    }
    pub(crate) async fn protected_logical_head(
        &self,
        timeline: TimelineId,
    ) -> Result<Seq, StoreExecutorError> {
        submit!(self, |reply| Command::ProtectedLogicalHead {
            timeline,
            reply
        })
    }

    /// The head a location of `subject` would be written after, once the
    /// store admits them as its writer.
    pub(crate) async fn location_writer_head(
        &self,
        timeline: TimelineId,
        subject: EntityId,
    ) -> Result<Seq, StoreExecutorError> {
        submit!(self, |reply| Command::Action(Box::new(
            LocationHeadCommand {
                timeline,
                subject,
                reply
            }
        )))
    }

    pub(crate) async fn erasure_status(&self) -> Result<ErasureHostStatusV1, StoreExecutorError> {
        submit!(self, |reply| Command::ErasureStatus { reply })
    }

    /// Move the recovered host and its Fork-admission slot into a new worker
    /// (ADR-109 revision 9, Decision 1 items 1, 2 and 7 step 5).
    ///
    /// The returned submitter is the only handle that can submit the private
    /// Fork-admission commands; the executor handle kept by the Gateway
    /// cannot construct them.
    pub(crate) fn new_with_fork_admission_host(
        host: ErasureExecutionHostV1,
        owntracks_owner_key: Option<[u8; 32]>,
        permit: ConsentAppendPermit,
        slot: ForkAdmissionSlotV1,
    ) -> Result<(Self, ForkAdmissionSubmitterV1), CoreError> {
        Self::bind_host(host, permit).map(|(host, host_timelines)| {
            let executor = Self::spawn(
                ExecutorStore::Host(host, Some(Box::new(slot))),
                owntracks_owner_key,
                host_timelines,
            );
            (executor.clone(), ForkAdmissionSubmitterV1 { executor })
        })
    }

    /// Submit one Fork-admission command from a plain OS thread and block for
    /// its reply (ADR-109 revision 9, Decision 1 item 5).
    ///
    /// Admission, deadline and lifecycle are those of every HTTP command,
    /// except that `Saturated` is retried with a short backoff until the
    /// command deadline. A command still queued at the deadline expires
    /// unexecuted; a started command is awaited to completion.
    ///
    /// `build` runs exactly once: the built command is shared by every
    /// admission attempt, and each retry only re-wraps it, so the values it
    /// captures are moved, never copied per attempt.
    fn submit_fork_admission<T, C: ForkAdmissionWorkV1>(
        &self,
        build: impl FnOnce(ForkAdmissionReplyV1<T>) -> C,
    ) -> ForkAdmissionSubmissionV1<T> {
        let deadline = Instant::now() + self.command_deadline();
        let lifecycle = Arc::new(CommandLifecycle::new());
        let (reply, result) = std::sync::mpsc::sync_channel(1);
        let command = Arc::new(Mutex::new(Some(build(reply))));
        loop {
            let attempt = Command::Action(Box::new(ForkAdmissionAttemptV1(Arc::clone(&command))));
            match self.try_submit(attempt, deadline, Arc::clone(&lifecycle)) {
                Ok(()) => {
                    // Only the queued attempt may keep the reply sender alive,
                    // so a discarded queue is observed as a dropped reply.
                    drop(command);
                    return await_fork_admission_reply(&result, &lifecycle, deadline);
                }
                Err(StoreExecutorError::Saturated) if Instant::now() < deadline => {
                    thread::sleep(FORK_ADMISSION_ADMISSION_BACKOFF);
                }
                Err(StoreExecutorError::Saturated) => {
                    return Err(ForkAdmissionSubmissionErrorV1::Busy);
                }
                Err(_) => return Err(ForkAdmissionSubmissionErrorV1::Unavailable),
            }
        }
    }
}

/// One admission attempt of a built Fork-admission command. Every attempt of
/// one submission shares the command; the attempt that runs or expires takes
/// it.
struct ForkAdmissionAttemptV1<C>(Arc<Mutex<Option<C>>>);

impl<C> ForkAdmissionAttemptV1<C> {
    fn take(&self) -> Option<C> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

impl<C: ForkAdmissionWorkV1> WorkerCommandV1 for ForkAdmissionAttemptV1<C> {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Some(command) = self.take() else {
            return;
        };
        command.run_work(state.store.fork_admission_target());
    }

    fn expire_unrun(self: Box<Self>) {
        let Some(command) = self.take() else {
            return;
        };
        command.refuse_work(ForkAdmissionSubmissionErrorV1::Busy);
    }
}

/// One private Fork-admission command kind the executor worker runs against
/// its host and slot, or refuses unrun.
trait ForkAdmissionWorkV1: Send + 'static {
    /// Run on the worker; a missing slot refuses the command as unavailable.
    fn run_work(self, target: Option<(&mut ErasureExecutionHostV1, &ForkAdmissionSlotV1)>);

    /// Reply that the command did not run.
    fn refuse_work(self, error: ForkAdmissionSubmissionErrorV1);
}

impl ForkAdmissionWorkV1 for ForkAdmissionCommandV1 {
    fn run_work(self, target: Option<(&mut ErasureExecutionHostV1, &ForkAdmissionSlotV1)>) {
        self.run_on(target);
    }

    fn refuse_work(self, error: ForkAdmissionSubmissionErrorV1) {
        self.refuse(error);
    }
}

/// The ADR-109 revision 12 classifier registration command: the committed
/// Fork's child and FAR1 digest. The issuer, session, and profile come from
/// the executor's slot.
struct ForkClassifierRegistrationCommandV1 {
    child: TimelineId,
    admission_digest: Hash,
    reply: ForkAdmissionReplyV1<ForkClassifierRegistrationV1>,
}

impl ForkAdmissionWorkV1 for ForkClassifierRegistrationCommandV1 {
    fn run_work(self, target: Option<(&mut ErasureExecutionHostV1, &ForkAdmissionSlotV1)>) {
        let Some((host, slot)) = target else {
            return send_fork_admission_refusal(
                &self.reply,
                ForkAdmissionSubmissionErrorV1::Unavailable,
            );
        };
        send_fork_admission_result(
            &self.reply,
            Ok(slot.register_classifier(host, self.child, self.admission_digest)),
        );
    }

    fn refuse_work(self, error: ForkAdmissionSubmissionErrorV1) {
        send_fork_admission_refusal(&self.reply, error);
    }
}

/// Backoff between admission retries of one saturated Fork-admission command.
const FORK_ADMISSION_ADMISSION_BACKOFF: Duration = Duration::from_millis(5);

/// Wait for one Fork-admission reply until the command deadline, then expire
/// the command if it is still queued or await its completion if it started.
fn await_fork_admission_reply<T>(
    result: &std::sync::mpsc::Receiver<ForkAdmissionSubmissionV1<T>>,
    lifecycle: &CommandLifecycle,
    deadline: Instant,
) -> ForkAdmissionSubmissionV1<T> {
    match result.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(reply) => reply,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) if lifecycle.expire_if_queued() => {
            Err(ForkAdmissionSubmissionErrorV1::Busy)
        }
        // A started command is awaited to completion with no deadline
        // (ADR-109 r9 Decision 1 item 5). A wedged worker therefore holds the
        // listener thread, and process shutdown bounds that thread's join
        // instead (`LocalForkAdmissionListenerV1::stop`).
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => result
            .recv()
            .unwrap_or(Err(ForkAdmissionSubmissionErrorV1::Lost)),
        // The reply was dropped unsent: before the start the executor
        // discarded the queue, after the start the worker failed.
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) if lifecycle.expire_if_queued() => {
            Err(ForkAdmissionSubmissionErrorV1::Unavailable)
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err(ForkAdmissionSubmissionErrorV1::Lost)
        }
    }
}

/// The private ADR-109 Fork-admission slot of one executor: the ADR-106
/// authority session opened on the host adapter, an immutable copy of the
/// FACR1 FAP1 policy (revision 9), and the session's take-once ADR-099 permit
/// issuer with the immutable FCP1 profile rows (revision 12).
///
/// It is installed with the host at startup and never exposed to HTTP. The
/// listener thread keeps only the session identity digest, so the slot is the
/// sole holder of the issuer and the profile: the protected composition is
/// the only registrar of profile-selected classifiers.
pub(crate) struct ForkAdmissionSlotV1 {
    session: ForkAdmissionAuthoritySessionV1,
    policy: ForkAuthenticationPolicyV1,
    issuer: ForkEventPermitIssuerV1,
    profile: Vec<ForkClassifierSourceV1>,
}

impl ForkAdmissionSlotV1 {
    /// Install one opened authority session with its pinned policy, the
    /// issuer taken from that session, and the activation FCP1 rows.
    #[must_use]
    pub(crate) const fn new(
        session: ForkAdmissionAuthoritySessionV1,
        issuer: ForkEventPermitIssuerV1,
        policy: ForkAuthenticationPolicyV1,
        profile: Vec<ForkClassifierSourceV1>,
    ) -> Self {
        Self {
            session,
            policy,
            issuer,
            profile,
        }
    }

    /// Register the FCP1 row selected by a committed Fork's durable FAR1
    /// (ADR-099 revision 11 section 3; ADR-109 revision 12).
    ///
    /// A descriptor with no profile row fails; it never falls back to another
    /// row. Every retry of the same FAR1 reuses one registration operation.
    fn register_classifier(
        &self,
        host: &mut ErasureExecutionHostV1,
        child: TimelineId,
        admission_digest: Hash,
    ) -> Result<(), ForkEventAuthorityErrorV1> {
        host.register_fork_classifier(
            (&self.issuer, &self.session),
            classifier_registration_operation_id(child, admission_digest),
            child,
            |descriptor| select_profile_source(&self.profile, descriptor),
        )
        .map(|_| ())
    }
}

/// Select the one FCP1 row for a durable FAR1 room revision descriptor hash
/// (ADR-099 revision 11 section 3). An absent descriptor selects nothing; it
/// never falls back to another row.
///
/// The executor slot and every test registration seam share this selection.
pub(crate) fn select_profile_source(
    profile: &[ForkClassifierSourceV1],
    descriptor: Hash,
) -> Option<ForkClassifierSourceV1> {
    profile
        .iter()
        .find(|source| source.input().room_revision_descriptor_hash == descriptor)
        .cloned()
}

/// Deterministic host-only FCR1 operation ID for one committed Fork, so every
/// recovery of the same FAR1 retries the same registration operation.
pub(crate) fn classifier_registration_operation_id(
    child: TimelineId,
    admission_digest: Hash,
) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pigloros/fork-classifier-registration-operation/v1");
    hasher.update(&child.inner().to_bytes());
    hasher.update(admission_digest.as_bytes());
    Hash::from_bytes(*hasher.finalize().as_bytes())
}

/// Why a Fork-admission command produced no store result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ForkAdmissionSubmissionErrorV1 {
    /// Definitely not run: the queue stayed saturated through the bounded
    /// admission wait, or the command expired while queued.
    Busy,
    /// Definitely not run: the executor is draining, closed, or unhealthy,
    /// or it holds no Fork-admission slot.
    Unavailable,
    /// The command started but its reply was lost, so its outcome is unknown.
    Lost,
}

/// One Fork-admission store result, or why none was produced.
pub(crate) type ForkAdmissionSubmissionV1<T> =
    Result<Result<T, ForkDeliveryJournalErrorV1>, ForkAdmissionSubmissionErrorV1>;

/// The ADR-099 outcome of one classifier registration command.
pub(crate) type ForkClassifierRegistrationV1 = Result<(), ForkEventAuthorityErrorV1>;

/// The response-delivery mark recorded after a FARL1 write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ForkDeliveryMarkV1 {
    /// The complete response was written.
    Delivered,
    /// The response write failed; the committed tuple stays recoverable.
    Uncertain,
}

type ForkAdmissionReplyV1<T> = std::sync::mpsc::SyncSender<ForkAdmissionSubmissionV1<T>>;

/// The five private journal commands (ADR-109 revision 9, Decision 1 item 4).
/// The sixth private command, the ADR-109 revision 12 classifier
/// registration, is `ForkClassifierRegistrationCommandV1`; both run through
/// `ForkAdmissionWorkV1`. They carry no FAL1 bytes, UID, or Owner; the
/// session and policy come from the executor's slot.
enum ForkAdmissionCommandV1 {
    Claim {
        tuple: ForkDeliveryTupleV1,
        reply: ForkAdmissionReplyV1<ForkDeliveryClaimOutcomeV1>,
    },
    Cancel {
        claim: ForkDeliveryClaimV1,
        reply: ForkAdmissionReplyV1<()>,
    },
    Execute {
        claim: ForkDeliveryClaimV1,
        command: Box<ForkAdmissionHostCommandV1>,
        reply: ForkAdmissionReplyV1<ForkDeliveryExecutionV1>,
    },
    Recover {
        tuple: ForkDeliveryTupleV1,
        proof: Box<ForkAdmissionRecoveryProofV1>,
        principal: Hash,
        reply: ForkAdmissionReplyV1<ForkAdmissionOperationResultV1>,
    },
    Mark {
        claim: ForkDeliveryClaimV1,
        mark: ForkDeliveryMarkV1,
        reply: ForkAdmissionReplyV1<()>,
    },
}

impl ForkAdmissionCommandV1 {
    fn run_on(self, target: Option<(&mut ErasureExecutionHostV1, &ForkAdmissionSlotV1)>) {
        let Some((host, slot)) = target else {
            return self.refuse(ForkAdmissionSubmissionErrorV1::Unavailable);
        };
        let session = &slot.session;
        match self {
            Self::Claim { tuple, reply } => {
                send_fork_admission_result(&reply, host.claim_fork_delivery(session, tuple));
            }
            Self::Cancel { claim, reply } => send_fork_admission_result(
                &reply,
                host.cancel_pending_fork_delivery(session, claim),
            ),
            Self::Execute {
                claim,
                command,
                reply,
            } => send_fork_admission_result(
                &reply,
                host.execute_claimed_fork_delivery(session, &slot.policy, claim, &command),
            ),
            Self::Recover {
                tuple,
                proof,
                principal,
                reply,
            } => send_fork_admission_result(
                &reply,
                host.recover_fork_delivery(session, tuple, &proof, principal),
            ),
            Self::Mark {
                claim,
                mark: ForkDeliveryMarkV1::Delivered,
                reply,
            } => send_fork_admission_result(
                &reply,
                host.mark_fork_delivery_delivered(session, claim),
            ),
            Self::Mark {
                claim,
                mark: ForkDeliveryMarkV1::Uncertain,
                reply,
            } => send_fork_admission_result(
                &reply,
                host.mark_fork_delivery_uncertain(session, claim),
            ),
        }
    }

    fn refuse(self, error: ForkAdmissionSubmissionErrorV1) {
        match self {
            Self::Claim { reply, .. } => send_fork_admission_refusal(&reply, error),
            Self::Cancel { reply, .. } | Self::Mark { reply, .. } => {
                send_fork_admission_refusal(&reply, error);
            }
            Self::Execute { reply, .. } => send_fork_admission_refusal(&reply, error),
            Self::Recover { reply, .. } => send_fork_admission_refusal(&reply, error),
        }
    }
}

fn send_fork_admission_result<T>(
    reply: &ForkAdmissionReplyV1<T>,
    result: Result<T, ForkDeliveryJournalErrorV1>,
) {
    // A submitter that already expired the command no longer listens.
    let _abandoned = reply.send(Ok(result));
}

fn send_fork_admission_refusal<T>(
    reply: &ForkAdmissionReplyV1<T>,
    error: ForkAdmissionSubmissionErrorV1,
) {
    let _abandoned = reply.send(Err(error));
}

/// Blocking Fork-admission submission handle for the ADR-109 listener thread.
///
/// It is issued once, with the slot, by the Gateway constructor that installs
/// the slot; the Gateway and its HTTP routes never hold it. Each call submits
/// one private Write-class command with the executor's admission, deadline
/// and lifecycle semantics and blocks the calling OS thread for its reply, so
/// it must not be called from an asynchronous task.
#[derive(Clone)]
pub(crate) struct ForkAdmissionSubmitterV1 {
    executor: StoreExecutor,
}

impl ForkAdmissionSubmitterV1 {
    /// Claim one delivery tuple.
    ///
    /// # Errors
    /// Returns why the command produced no store result.
    pub(crate) fn claim_fork_delivery(
        &self,
        tuple: ForkDeliveryTupleV1,
    ) -> ForkAdmissionSubmissionV1<ForkDeliveryClaimOutcomeV1> {
        self.executor
            .submit_fork_admission(|reply| ForkAdmissionCommandV1::Claim { tuple, reply })
    }

    /// Delete one fenced Pending claim.
    ///
    /// # Errors
    /// Returns why the command produced no store result.
    pub(crate) fn cancel_pending_fork_delivery(
        &self,
        claim: ForkDeliveryClaimV1,
    ) -> ForkAdmissionSubmissionV1<()> {
        self.executor
            .submit_fork_admission(|reply| ForkAdmissionCommandV1::Cancel { claim, reply })
    }

    /// Execute one signed FAC1 for a claimed tuple through the host.
    ///
    /// # Errors
    /// Returns why the command produced no store result.
    pub(crate) fn execute_claimed_fork_delivery(
        &self,
        claim: ForkDeliveryClaimV1,
        command: &ForkAdmissionHostCommandV1,
    ) -> ForkAdmissionSubmissionV1<ForkDeliveryExecutionV1> {
        self.executor
            .submit_fork_admission(|reply| ForkAdmissionCommandV1::Execute {
                claim,
                command: Box::new(command.clone()),
                reply,
            })
    }

    /// Recover one retained tuple through a signed FRP1 and the transient
    /// Principal digest of the current peer.
    ///
    /// # Errors
    /// Returns why the command produced no store result.
    pub(crate) fn recover_fork_delivery(
        &self,
        tuple: ForkDeliveryTupleV1,
        proof: &ForkAdmissionRecoveryProofV1,
        principal: Hash,
    ) -> ForkAdmissionSubmissionV1<ForkAdmissionOperationResultV1> {
        self.executor
            .submit_fork_admission(|reply| ForkAdmissionCommandV1::Recover {
                tuple,
                proof: Box::new(proof.clone()),
                principal,
                reply,
            })
    }

    /// Record the response-delivery outcome of a committed claim.
    ///
    /// # Errors
    /// Returns why the command produced no store result.
    pub(crate) fn mark_fork_delivery(
        &self,
        claim: ForkDeliveryClaimV1,
        mark: ForkDeliveryMarkV1,
    ) -> ForkAdmissionSubmissionV1<()> {
        self.executor
            .submit_fork_admission(|reply| ForkAdmissionCommandV1::Mark { claim, mark, reply })
    }

    /// Register the profile-selected classifier of one committed Fork
    /// (ADR-109 revision 12).
    ///
    /// # Errors
    /// Returns why the command produced no store result; the inner result is
    /// the ADR-099 registration outcome.
    pub(crate) fn register_fork_classifier(
        &self,
        child: TimelineId,
        admission_digest: Hash,
    ) -> ForkAdmissionSubmissionV1<ForkClassifierRegistrationV1> {
        self.executor
            .submit_fork_admission(|reply| ForkClassifierRegistrationCommandV1 {
                child,
                admission_digest,
                reply,
            })
    }
}

/// Test-only worker command that blocks the worker until it is released.
#[cfg(test)]
struct WorkerBlockForTestV1 {
    started: std::sync::mpsc::SyncSender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
impl WorkerCommandV1 for WorkerBlockForTestV1 {
    fn run_on_worker(self: Box<Self>, _state: &mut ExecutorState) {
        let _started = self.started.send(());
        let _released = self.release.recv();
    }

    fn expire_unrun(self: Box<Self>) {}
}

/// Test-only worker command that reads the live authority store's denials.
#[cfg(test)]
struct LoadDenialsForTestV1 {
    reply: std::sync::mpsc::SyncSender<Vec<(u64, pos_core::AuthorizationDenialEvidenceV1)>>,
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
impl WorkerCommandV1 for LoadDenialsForTestV1 {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let ExecutorStore::Host(host, _) = &mut state.store else {
            return;
        };
        let Ok(mut sender) = host.command_sender() else {
            return;
        };
        let loaded = sender.with_scheduled_admission(|ports| {
            ports.load_authorization_denials(0, pos_core::MAX_AUTHORIZATION_DENIALS_PER_READ)
        });
        if let Ok(Ok(records)) = loaded {
            drop(self.reply.send(records));
        }
    }

    fn expire_unrun(self: Box<Self>) {}
}

/// Purge one bounded batch of expired human action admission receipts.
///
/// It shares the boxed worker seam because only the host-owned store exposes
/// the admitted-batch port; a test store without one fails closed.
struct PurgeActionReceiptsCommand {
    limit: NonZeroUsize,
    reply: oneshot::Sender<Result<PurgeOutcome, StoreExecutorError>>,
}

impl WorkerCommandV1 for PurgeActionReceiptsCommand {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let limit = self.limit;
        let result = match &mut state.store {
            ExecutorStore::Host(host, _) => host
                .command_sender()
                .and_then(|mut sender| {
                    sender.with_scheduled_admission(|ports| {
                        ports.purge_expired_pipeline_receipts_bounded(limit)
                    })
                })
                .map_err(host_error_to_core)
                .and_then(std::convert::identity)
                .map_err(StoreExecutorError::Store),
            #[cfg(test)]
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => Err(
                StoreExecutorError::Store(CoreError::ErasureContainmentUnavailable),
            ),
        };
        drop(self.reply.send(result));
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

/// Append one batch of denial evidence to the host's authority store.
///
/// It runs as its own Write-class command, after the caller released the
/// commit fence, so an authority replacement never waits behind it. The
/// receipt names exactly what committed; a host fault commits nothing. Only
/// the test-only `Generic` and `Gateway` stores lack the authority ports;
/// production always runs on `Host`.
struct DenialEvidenceCommand {
    authorization: Arc<GatewayAuthorization>,
    batch: DenialEvidenceBatch,
    reply: oneshot::Sender<Result<DenialEvidenceReceipt, StoreExecutorError>>,
}

impl WorkerCommandV1 for DenialEvidenceCommand {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self {
            authorization,
            batch,
            reply,
        } = *self;
        let receipt = match &mut state.store {
            ExecutorStore::Host(host, _) => host
                .command_sender()
                .and_then(|mut sender| {
                    sender.with_scheduled_admission(|ports| {
                        authorization.record_denial(ports, &batch)
                    })
                })
                .unwrap_or_default(),
            #[cfg(test)]
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => {
                DenialEvidenceReceipt::default()
            }
        };
        drop(reply.send(Ok(receipt)));
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

/// Read one recorded authority chain from the host's authority store.
///
/// Only the test-only `Generic` and `Gateway` stores lack the authority
/// ports; they answer unavailable, so an authorizer bound to them fails
/// closed.
struct LoadAuthorityCommand {
    leaf_grant_id: Hash,
    reply: oneshot::Sender<
        Result<Result<PersistedAuthorityV1, AuthorityPersistenceErrorV1>, StoreExecutorError>,
    >,
}

impl WorkerCommandV1 for LoadAuthorityCommand {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self {
            leaf_grant_id,
            reply,
        } = *self;
        let loaded = match &mut state.store {
            ExecutorStore::Host(host, _) => host
                .command_sender()
                .and_then(|mut sender| {
                    sender.with_scheduled_admission(|ports| ports.load_authority(leaf_grant_id))
                })
                .unwrap_or(Err(AuthorityPersistenceErrorV1::Unavailable)),
            #[cfg(test)]
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => {
                Err(AuthorityPersistenceErrorV1::Unavailable)
            }
        };
        drop(reply.send(Ok(loaded)));
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

struct LocationHeadCommand {
    timeline: TimelineId,
    subject: EntityId,
    reply: oneshot::Sender<Result<Seq, StoreExecutorError>>,
}

impl WorkerCommandV1 for LocationHeadCommand {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self {
            timeline,
            subject,
            reply,
        } = *self;
        send_store_result(reply, state.store.location_writer_head(timeline, subject));
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

struct ProducedUnderCommand {
    commit: Option<(TimelineId, Seq)>,
    reply: oneshot::Sender<
        Result<Option<crate::mode_profile::GatewayProducedUnderV1>, StoreExecutorError>,
    >,
}

impl WorkerCommandV1 for ProducedUnderCommand {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self { commit, reply } = *self;
        let produced = match &mut state.store {
            ExecutorStore::Host(host, _) => {
                crate::mode_profile::produced_under_v1(host.gateway_mode_binding(), commit)
            }
            #[cfg(test)]
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => None,
        };
        drop(reply.send(Ok(produced)));
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

/// Store-owned fields read for `GET /v1/authoring-context`.
pub(crate) struct AuthoringContextStoreSnapshotV1 {
    pub(crate) redaction_generation: u64,
    pub(crate) world_bodies_head: u64,
    pub(crate) world_bodies: Vec<EntityId>,
}

struct AuthoringContextSnapshotCommand {
    reply: oneshot::Sender<Result<AuthoringContextStoreSnapshotV1, StoreExecutorError>>,
}

impl WorkerCommandV1 for AuthoringContextSnapshotCommand {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let result = match &mut state.store {
            ExecutorStore::Host(host, _) => read_host_authoring_context_snapshot(host),
            #[cfg(test)]
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => Err(
                StoreExecutorError::Store(CoreError::ErasureContainmentUnavailable),
            ),
        };
        drop(self.reply.send(result));
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

fn sender_authoring_context_snapshot(
    reads: &mut ErasureReadSenderV1<'_>,
) -> Result<(u64, Vec<Event>), ErasureHostErrorV1> {
    reads.export_redaction_generation().and_then(|generation| {
        crate::world_bodies::recorded_events_on_sender(reads).map(|events| (generation, events))
    })
}

fn world_bodies_record_error(error: crate::world_bodies::WorldBodiesErrorV1) -> StoreExecutorError {
    StoreExecutorError::Store(CoreError::Storage(error.to_string()))
}

fn read_host_authoring_context_snapshot(
    host: &mut ErasureExecutionHostV1,
) -> Result<AuthoringContextStoreSnapshotV1, StoreExecutorError> {
    let (redaction_generation, events) = host
        .read_fenced(sender_authoring_context_snapshot)
        .map_err(consent_read::executor_error)?;
    let (world_bodies_head, world_bodies) =
        crate::world_bodies::latest_bodies_with_head(&events).map_err(world_bodies_record_error)?;
    Ok(AuthoringContextStoreSnapshotV1 {
        redaction_generation,
        world_bodies_head,
        world_bodies,
    })
}

/// The result of one Gateway revision operation on the host store (#304).
type RevisionResultV1<T> = Result<T, GatewayRevisionErrorV1>;

/// One Gateway revision operation, run on the host's revision port.
type RevisionOperationV1<T> =
    Box<dyn FnOnce(&mut dyn GatewayRevisionPortV1) -> RevisionResultV1<T> + Send>;

/// One boxed Gateway revision operation and its reply.
///
/// It runs as a Write-class command on the host's revision port, so a
/// revision commit is linearised with every other store write. Only the
/// test-only `Generic` and `Gateway` stores lack the port; they answer
/// unavailable.
struct RevisionCommand<T> {
    operation: RevisionOperationV1<T>,
    reply: oneshot::Sender<Result<RevisionResultV1<T>, StoreExecutorError>>,
}

impl<T: Send + 'static> WorkerCommandV1 for RevisionCommand<T> {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self { operation, reply } = *self;
        let result = match &mut state.store {
            ExecutorStore::Host(host, _) => host
                .command_sender()
                .and_then(|mut sender| sender.with_gateway_revisions(operation))
                .unwrap_or(Err(GatewayRevisionErrorV1::Unavailable)),
            #[cfg(test)]
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => {
                Err(GatewayRevisionErrorV1::Unavailable)
            }
        };
        drop(reply.send(Ok(result)));
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

/// An operation on the host store's erasure host.
#[cfg(target_os = "linux")]
type HostOperationV1<T> = Box<dyn FnOnce(&mut ErasureExecutionHostV1) -> T + Send>;

/// Runs an operation on the host store's erasure host.
#[cfg(target_os = "linux")]
struct HostCommandV1<T> {
    operation: HostOperationV1<T>,
    reply: oneshot::Sender<Result<Option<T>, StoreExecutorError>>,
}

#[cfg(target_os = "linux")]
impl<T: Send + 'static> WorkerCommandV1 for HostCommandV1<T> {
    fn run_on_worker(self: Box<Self>, state: &mut ExecutorState) {
        let Self { operation, reply } = *self;
        let ran = match &mut state.store {
            ExecutorStore::Host(host, _) => Some(operation(host.as_mut())),
            #[cfg(test)]
            ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => None,
        };
        drop(reply.send(Ok(ran)));
    }

    fn expire_unrun(self: Box<Self>) {
        drop(self.reply.send(Err(StoreExecutorError::DeadlineExceeded)));
    }
}

#[cfg(target_os = "linux")]
impl StoreExecutor {
    /// Run `operation` on the host store's erasure host as one command; `None`
    /// for a store without one.
    pub(crate) async fn run_on_host<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut ErasureExecutionHostV1) -> T + Send + 'static,
    ) -> Result<Option<T>, StoreExecutorError> {
        submit!(self, |reply| Command::Action(Box::new(HostCommandV1 {
            operation: Box::new(operation),
            reply,
        })))
    }

    /// Whether the store records `timeline` without an owner; `false` for one
    /// it does not record, which a write refuses by itself.
    ///
    /// Only the recorded owner is read, no content, so no consent or erasure
    /// state of the Timeline is in the way of the write's own refusal.
    ///
    /// # Errors
    /// The refusal of the read. A Timeline whose owner can't be read must not
    /// be written to.
    pub(crate) async fn records_no_owner(
        &self,
        timeline: TimelineId,
    ) -> Result<bool, StoreExecutorError> {
        let read = self
            .run_on_host(move |host| {
                host.read_sender().and_then(|mut reads| {
                    if reads.recorded_timeline_owner(timeline)?.is_some() {
                        return Ok(false);
                    }
                    let recorded = reads.timeline_ids_with_name_prefix("");
                    recorded.map(|timelines| timelines.contains(&timeline))
                })
            })
            .await?;
        read.unwrap_or(Err(ErasureHostErrorV1::RecoveryUnavailable))
            .map_err(|error| StoreExecutorError::Store(host_error_to_core(error)))
    }
}

/// Test-only worker command that does nothing.
#[cfg(test)]
struct WorkerNoopForTestV1;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
impl WorkerCommandV1 for WorkerNoopForTestV1 {
    fn run_on_worker(self: Box<Self>, _state: &mut ExecutorState) {}

    fn expire_unrun(self: Box<Self>) {}
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
impl StoreExecutor {
    /// Block the worker on one admitted command until the returned sender
    /// sends or is dropped.
    pub(crate) fn block_worker_for_test(
        &self,
    ) -> Result<std::sync::mpsc::SyncSender<()>, StoreExecutorError> {
        let (started, worker_started) = std::sync::mpsc::sync_channel(1);
        let (release, worker_release) = std::sync::mpsc::sync_channel(1);
        self.try_submit(
            Command::Action(Box::new(WorkerBlockForTestV1 {
                started,
                release: worker_release,
            })),
            Instant::now() + Duration::from_mins(1),
            Arc::new(CommandLifecycle::new()),
        )?;
        worker_started
            .recv()
            .map_err(|_| StoreExecutorError::Unhealthy)?;
        Ok(release)
    }

    /// The denial records the running host's authority store holds.
    pub(crate) fn authorization_denials_for_test(
        &self,
    ) -> Result<Vec<(u64, pos_core::AuthorizationDenialEvidenceV1)>, StoreExecutorError> {
        let (reply, records) = std::sync::mpsc::sync_channel(1);
        self.try_submit(
            Command::Action(Box::new(LoadDenialsForTestV1 { reply })),
            Instant::now() + Duration::from_mins(1),
            Arc::new(CommandLifecycle::new()),
        )?;
        records.recv().map_err(|_| StoreExecutorError::Unhealthy)
    }

    /// Admit no-op writes until the queue is saturated; returns their count.
    pub(crate) fn saturate_for_test(&self) -> usize {
        let mut admitted = 0;
        while self
            .try_submit(
                Command::Action(Box::new(WorkerNoopForTestV1)),
                Instant::now() + Duration::from_mins(1),
                Arc::new(CommandLifecycle::new()),
            )
            .is_ok()
        {
            admitted += 1;
        }
        admitted
    }

    /// Commands admitted and not yet finished.
    pub(crate) fn admitted_for_test(&self) -> usize {
        QUEUE_CAPACITY - self.control.global_budget.available_permits()
    }
}

async fn await_command_result<T, E>(
    executor: &StoreExecutor,
    mut reply: oneshot::Receiver<Result<T, E>>,
    lifecycle: Arc<CommandLifecycle>,
    deadline: Instant,
) -> Result<T, E>
where
    E: From<StoreExecutorError>,
{
    let timeout_result =
        tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), &mut reply).await;
    let result = if let Ok(result) = timeout_result {
        result
    } else {
        if lifecycle.expire_if_queued() {
            return Err(StoreExecutorError::DeadlineExceeded.into());
        }
        reply.await
    };
    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(executor.reply_closed_error().into()),
    }
}

fn set_lifecycle_state(current_state: &Mutex<LifecycleState>, state: LifecycleState) {
    let mut current = match current_state.lock() {
        Ok(current) => current,
        Err(poisoned) => poisoned.into_inner(),
    };
    *current = state;
}

fn register_worker(control: &ExecutorControl, worker: std::io::Result<JoinHandle<()>>) {
    match worker {
        Ok(worker) => {
            let mut join = match control.join.lock() {
                Ok(join) => join,
                Err(poisoned) => poisoned.into_inner(),
            };
            *join = Some(worker);
            drop(join);
        }
        Err(_) => set_lifecycle_state(
            control.state.as_ref(),
            LifecycleState::Unhealthy {
                retryable_shutdown: false,
            },
        ),
    }
}

fn take_worker_runtime(
    lifecycle_state: &Mutex<LifecycleState>,
    runtime: std::io::Result<tokio::runtime::Runtime>,
) -> Option<tokio::runtime::Runtime> {
    runtime.map_or_else(
        |_| {
            set_lifecycle_state(
                lifecycle_state,
                LifecycleState::Unhealthy {
                    retryable_shutdown: false,
                },
            );
            None
        },
        Some,
    )
}

fn worker_loop(
    lifecycle_state: &Arc<Mutex<LifecycleState>>,
    shutdown: Arc<Notify>,
    receiver: &mut mpsc::Receiver<CommandEnvelope>,
    store: ExecutorStore,
    owntracks_owner_key: Option<[u8; 32]>,
    #[cfg(test)] observer: Option<Arc<SchedulerObserver>>,
) {
    let runtime = catch_unwind(AssertUnwindSafe(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }))
    .unwrap_or_else(|_| Err(std::io::Error::other("runtime construction panicked")));
    worker_loop_with_runtime(
        lifecycle_state,
        shutdown,
        receiver,
        store,
        owntracks_owner_key,
        #[cfg(test)]
        observer,
        runtime,
        #[cfg(test)]
        false,
    );
}

fn worker_loop_with_runtime(
    lifecycle_state: &Arc<Mutex<LifecycleState>>,
    shutdown: Arc<Notify>,
    receiver: &mut mpsc::Receiver<CommandEnvelope>,
    store: ExecutorStore,
    owntracks_owner_key: Option<[u8; 32]>,
    #[cfg(test)] observer: Option<Arc<SchedulerObserver>>,
    runtime: std::io::Result<tokio::runtime::Runtime>,
    #[cfg(test)] start_draining: bool,
) {
    let worker_result = catch_unwind(AssertUnwindSafe(|| {
        let Some(runtime) = take_worker_runtime(lifecycle_state.as_ref(), runtime) else {
            return;
        };
        runtime.block_on(worker_loop_async(
            Arc::clone(lifecycle_state),
            shutdown,
            receiver,
            store,
            owntracks_owner_key,
            #[cfg(test)]
            observer,
            #[cfg(test)]
            start_draining,
        ));
    }));
    match worker_result {
        Ok(()) => {
            let mut state = match lifecycle_state.lock() {
                Ok(state) => state,
                Err(poisoned) => poisoned.into_inner(),
            };
            if matches!(*state, LifecycleState::Open) {
                *state = LifecycleState::Closed;
            }
        }
        Err(_) => set_lifecycle_state(
            lifecycle_state.as_ref(),
            LifecycleState::Unhealthy {
                retryable_shutdown: false,
            },
        ),
    }
}

async fn worker_loop_async(
    lifecycle_state: Arc<Mutex<LifecycleState>>,
    shutdown: Arc<Notify>,
    receiver: &mut mpsc::Receiver<CommandEnvelope>,
    store: ExecutorStore,
    owntracks_owner_key: Option<[u8; 32]>,
    #[cfg(test)] observer: Option<Arc<SchedulerObserver>>,
    #[cfg(test)] start_draining: bool,
) {
    let mut state = ExecutorState {
        store,
        owntracks_owner_key,
        owntracks_rate_limiter: OwnTracksRateLimiter {
            buckets: HashMap::new(),
        },
    };
    let mut pending = Vec::new();
    #[cfg(test)]
    let mut draining = start_draining;
    #[cfg(not(test))]
    let mut draining = false;
    let mut disconnected = false;
    let mut reads_since_write = 0;
    loop {
        if pending.is_empty() {
            if matches!((draining, disconnected), (true, _) | (false, true)) {
                disconnected = match drain_available(receiver, &mut pending) {
                    QueueDrainOutcome::Disconnected => true,
                    QueueDrainOutcome::Open => disconnected,
                };
                if pending.is_empty() {
                    break;
                }
            } else {
                let next_received = tokio::select! {
                    biased;
                    envelope = receiver.recv() => envelope,
                    () = shutdown.notified() => {
                        draining = true;
                        continue;
                    }
                };
                if let Some(envelope) = next_received {
                    pending.push(envelope);
                } else {
                    disconnected = true;
                    continue;
                }
            }
        }
        disconnected = match drain_available(receiver, &mut pending) {
            QueueDrainOutcome::Disconnected => true,
            QueueDrainOutcome::Open => disconnected,
        };
        #[cfg(test)]
        if let Some(observer) = &observer {
            observer.drain_completed(pending.len(), disconnected);
        }
        let index = select_pending_index(&pending, reads_since_write);
        if matches!(
            pending[index]
                .lifecycle
                .claim_for_execution(pending[index].deadline),
            ExecutionClaim::Expired
        ) {
            expire_envelope(pending.remove(index));
            continue;
        }
        #[cfg(test)]
        let admission_ordinal = pending[index].admission_ordinal;
        let CommandEnvelope {
            command,
            class,
            global_permit,
            read_permit,
            ..
        } = pending.remove(index);
        let permit_owners = (global_permit, read_permit);
        #[cfg(test)]
        if let Some(observer) = &observer {
            observer.selected(admission_ordinal, class, reads_since_write);
        }
        reads_since_write = match class {
            CommandClass::Read => reads_since_write.saturating_add(1).min(READ_BURST),
            CommandClass::Write => 0,
        };
        let execution = catch_unwind(AssertUnwindSafe(|| execute(&mut state, command)));
        drop(permit_owners);
        if let Err(payload) = execution {
            set_lifecycle_state(
                lifecycle_state.as_ref(),
                LifecycleState::Unhealthy {
                    retryable_shutdown: false,
                },
            );
            std::panic::resume_unwind(payload);
        }
    }
    drop(pending);
    close_store_after_drain(state.store, lifecycle_state.as_ref());
}

/// End the host's store after a clean drain. A refused close leaves the
/// connection retained until the process exits and marks the executor
/// unhealthy.
fn close_store_after_drain(store: ExecutorStore, lifecycle_state: &Mutex<LifecycleState>) {
    let closed = match store {
        ExecutorStore::Host(host, slot) => {
            drop(slot);
            host.close().is_ok()
        }
        #[cfg(test)]
        ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => true,
    };
    if !closed {
        set_lifecycle_state(
            lifecycle_state,
            LifecycleState::Unhealthy {
                retryable_shutdown: false,
            },
        );
    }
}

enum QueueDrainOutcome {
    Open,
    Disconnected,
}

fn drain_available(
    receiver: &mut mpsc::Receiver<CommandEnvelope>,
    pending: &mut Vec<CommandEnvelope>,
) -> QueueDrainOutcome {
    loop {
        match receiver.try_recv() {
            Ok(envelope) => pending.push(envelope),
            Err(mpsc::error::TryRecvError::Empty) => return QueueDrainOutcome::Open,
            Err(mpsc::error::TryRecvError::Disconnected) => return QueueDrainOutcome::Disconnected,
        }
    }
}

fn select_pending_index(pending: &[CommandEnvelope], reads_since_write: u8) -> usize {
    let preferred = if reads_since_write < READ_BURST {
        CommandClass::Read
    } else {
        CommandClass::Write
    };
    let fallback = match preferred {
        CommandClass::Read => CommandClass::Write,
        CommandClass::Write => CommandClass::Read,
    };
    let preferred_index = pending
        .iter()
        .enumerate()
        .filter(|(_, envelope)| envelope.class == preferred)
        .min_by_key(|(_, envelope)| envelope.admission_ordinal);
    preferred_index.map_or_else(
        || {
            pending
                .iter()
                .enumerate()
                .filter(|(_, envelope)| envelope.class == fallback)
                .min_by_key(|(_, envelope)| envelope.admission_ordinal)
                .map_or(0, |(index, _)| index)
        },
        |(index, _)| index,
    )
}

// Keep the exhaustive timeout dispatch below the worker's complexity budget;
// the named seam also lets the timeout path be tested without running the
// worker loop.
fn expire_command(command: Command) {
    expire_command_impl(command);
}

fn expire_command_impl(command: Command) {
    match command {
        Command::PrepareOwnTracksIngress { reply, .. } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        Command::AdmitGeoLocation { reply, .. } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        Command::Purge { reply, .. } | Command::RemoveAppendIdentitiesBounded { reply, .. } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        Command::PendingAppendIdentityCleanup { reply } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        Command::RootCount { reply, .. } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        Command::Create { reply, .. } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        Command::Read { reply, .. } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        Command::Append { reply, .. } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        Command::Action(command) | Command::ReadAction(command) => command.expire_unrun(),
        #[cfg(test)]
        Command::AppendIdentified { reply, .. } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        #[cfg(test)]
        Command::GetTimeline { reply, .. } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        Command::ProtectedLogicalHead { reply, .. } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        Command::ErasureStatus { reply } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        #[cfg(test)]
        Command::Panic { reply } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
        #[cfg(test)]
        Command::PanicRead { reply } => {
            drop(reply.send(Err(StoreExecutorError::DeadlineExceeded)));
        }
    }
}

fn expire_envelope(CommandEnvelope { command, .. }: CommandEnvelope) {
    expire_command(command);
}

fn send_store_result<T>(
    reply: oneshot::Sender<Result<T, StoreExecutorError>>,
    result: Result<T, CoreError>,
) {
    drop(reply.send(result.map_err(StoreExecutorError::Store)));
}

fn prepare_owntracks_ingress(
    state: &mut ExecutorState,
    basic_handle: [u8; 32],
    basic_secret: [u8; 32],
    payload: pos_core::CanonicalBytes,
) -> Result<PreparedOwnTracksIngressOutcome, CoreError> {
    let Some(owner_key) = state.owntracks_owner_key else {
        return Err(CoreError::GeographicAdmissionUnavailable);
    };
    let input = owntracks_input(owner_key, basic_handle, basic_secret, payload);
    let prepared = state.store.prepare_owntracks_ingress(input)?;
    if !state.owntracks_rate_limiter.allow(prepared.rate_key()) {
        return Ok(PreparedOwnTracksIngressOutcome::RateLimited);
    }
    Ok(PreparedOwnTracksIngressOutcome::Prepared(Box::new(
        prepared,
    )))
}

fn owntracks_input(
    owner_key: [u8; 32],
    basic_handle: [u8; 32],
    basic_secret: [u8; 32],
    payload: pos_core::CanonicalBytes,
) -> OwnTracksIngressInputV1 {
    let mut verifier_material = Vec::with_capacity(96);
    verifier_material.extend_from_slice(b"pigloros/owntracks/verifier/v1\0");
    verifier_material.extend_from_slice(&basic_handle);
    verifier_material.extend_from_slice(&basic_secret);
    let candidate_verifier = *blake3::keyed_hash(&owner_key, &verifier_material).as_bytes();
    let rate_key = owntracks_key(
        &owner_key,
        b"pigloros/owntracks/rate/v1\0",
        basic_handle,
        basic_secret,
        &payload,
        false,
    );
    let intent = owntracks_key(
        &owner_key,
        b"pigloros/owntracks/intent/v1\0",
        basic_handle,
        basic_secret,
        &payload,
        true,
    );
    let fingerprint = owntracks_key(
        &owner_key,
        b"pigloros/owntracks/fingerprint/v1\0",
        basic_handle,
        basic_secret,
        &payload,
        true,
    );
    OwnTracksIngressInputV1::new(candidate_verifier, rate_key, intent, fingerprint, payload)
}

fn owntracks_key(
    owner_key: &[u8; 32],
    domain: &[u8],
    basic_handle: [u8; 32],
    basic_secret: [u8; 32],
    payload: &pos_core::CanonicalBytes,
    includes_payload: bool,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(owner_key);
    hasher.update(domain);
    hasher.update(&basic_handle);
    if includes_payload {
        hasher.update(&basic_secret);
        hasher.update(payload.as_slice());
    }
    *hasher.finalize().as_bytes()
}

enum CommandExecution {
    Completed,
}

// Keep the exhaustive command dispatch below the worker's complexity budget;
// the worker remains responsible only for sequencing and panic containment.
fn execute(state: &mut ExecutorState, command: Command) -> CommandExecution {
    execute_command_impl(state, command)
}

fn execute_command_impl(state: &mut ExecutorState, command: Command) -> CommandExecution {
    match command {
        Command::PrepareOwnTracksIngress {
            basic_handle,
            basic_secret,
            payload,
            reply,
        } => {
            send_store_result(
                reply,
                prepare_owntracks_ingress(state, basic_handle, basic_secret, payload),
            );
        }
        Command::AdmitGeoLocation { request, reply } => {
            execute_geo_location_command(state, request, reply);
        }
        Command::Purge { limit, reply } => execute_purge_command(state, limit, reply),
        Command::RemoveAppendIdentitiesBounded {
            scope,
            limit,
            reply,
        } => execute_remove_append_identities_command(state, scope, limit, reply),
        Command::PendingAppendIdentityCleanup { reply } => {
            execute_pending_append_identity_cleanup_command(state, reply);
        }
        Command::RootCount {
            maximum,
            host_roots,
            reply,
        } => {
            execute_root_count_command(state, maximum, &host_roots, reply);
        }
        Command::Create { name, owner, reply } => {
            execute_create_command(state, &name, owner, reply);
        }
        Command::Read {
            timeline,
            range,
            bounds,
            expected_generation,
            reply,
        } => execute_read_page_command(state, timeline, range, bounds, expected_generation, reply),
        Command::Append {
            timeline,
            drafts,
            maximum,
            reply,
        } => execute_append_command(state, timeline, &drafts, maximum, reply),
        Command::Action(command) | Command::ReadAction(command) => command.run_on_worker(state),
        #[cfg(test)]
        Command::AppendIdentified {
            timeline,
            identity,
            intent,
            maximum,
            reply,
        } => execute_append_identified_command(state, timeline, identity, intent, maximum, reply),
        #[cfg(test)]
        Command::GetTimeline { timeline, reply } => {
            execute_get_timeline_command(state, timeline, reply);
        }
        Command::ProtectedLogicalHead { timeline, reply } => {
            send_store_result(reply, state.store.protected_logical_head(timeline));
        }
        Command::ErasureStatus { reply } => {
            drop(reply.send(Ok(state.store.erasure_status())));
        }
        #[cfg(test)]
        Command::Panic { reply } | Command::PanicRead { reply } => {
            drop(reply.send(Err(StoreExecutorError::Unhealthy)));
            std::panic::resume_unwind(Box::new("test store executor worker panic"));
        }
    }
    CommandExecution::Completed
}

fn execute_geo_location_command(
    state: &mut ExecutorState,
    request: GeoLocationAdmissionRequestV1,
    reply: oneshot::Sender<Result<GeoLocationAdmissionOutcome, StoreExecutorError>>,
) {
    let result = state.store.admit_geo_location(request);
    send_store_result(reply, result);
}

fn execute_remove_append_identities_command(
    state: &mut ExecutorState,
    scope: AppendDedupScope,
    limit: NonZeroUsize,
    reply: oneshot::Sender<Result<PurgeOutcome, StoreExecutorError>>,
) {
    send_store_result(
        reply,
        state.store.execute(
            |host| {
                host.command_sender()
                    .and_then(|mut sender| sender.remove_append_identities_bounded(scope, limit))
            },
            |store| store.remove_append_identities_bounded(scope, limit),
        ),
    );
}

fn execute_pending_append_identity_cleanup_command(
    state: &mut ExecutorState,
    reply: oneshot::Sender<Result<Option<AppendDedupScope>, StoreExecutorError>>,
) {
    send_store_result(
        reply,
        state.store.execute(
            |host| {
                host.command_sender()
                    .and_then(|mut sender| sender.pending_append_identity_cleanup())
            },
            |store| store.pending_append_identity_cleanup(),
        ),
    );
}

fn execute_purge_command(
    state: &mut ExecutorState,
    limit: NonZeroUsize,
    reply: oneshot::Sender<Result<PurgeOutcome, StoreExecutorError>>,
) {
    send_store_result(
        reply,
        state.store.execute(
            |host| {
                host.command_sender()
                    .and_then(|mut sender| sender.purge_expired_append_identities_bounded(limit))
            },
            |store| store.purge_expired_append_identities_bounded(limit),
        ),
    );
}

/// Count the client root Timelines: the host counts every root except the
/// host roots it records. A test store has no host Timelines to leave out.
fn execute_root_count_command(
    state: &mut ExecutorState,
    maximum: usize,
    host_roots: &[TimelineId],
    reply: oneshot::Sender<Result<usize, StoreExecutorError>>,
) {
    send_store_result(
        reply,
        state.store.execute_fenced(
            |host| {
                host.read_fenced(|sender| {
                    sender.client_root_timeline_count_bounded(maximum, host_roots)
                })
            },
            |store| store.root_timeline_count_bounded(maximum),
        ),
    );
}

/// Create a root Timeline; the host records `owner` at creation (ADR-136
/// §1). A test store has no owner seam, so it refuses an owned root rather
/// than create it unowned.
fn execute_create_command(
    state: &mut ExecutorState,
    name: &str,
    owner: Option<EntityId>,
    reply: oneshot::Sender<Result<Timeline, StoreExecutorError>>,
) {
    send_store_result(
        reply,
        state.store.execute_mapped(
            |host| {
                // Both arms borrow `sender` mutably, so this cannot be one
                // `map_or_else` with two closures.
                host.command_sender().and_then(|mut sender| match owner {
                    Some(owner) => sender.create_owned_timeline(name, owner),
                    None => sender.create_timeline(name),
                })
            },
            |store| {
                if owner.is_some() {
                    Err(CoreError::Storage(
                        "a test store records no Timeline owner".to_owned(),
                    ))
                } else {
                    store.create_timeline(name)
                }
            },
            owned_creation_error,
        ),
    );
}

/// The error of a refused page read of `timeline`.
///
/// The read fence cannot vouch for a Timeline the store does not record, so
/// that one is answered as not found rather than as unreadable state. The
/// callers authorize the read before it, and every other refusal stands.
fn page_refusal(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    error: consent_read::FencedReadErrorV1,
) -> StoreExecutorError {
    let refusal = consent_read::executor_error(error);
    let unvouched = matches!(
        refusal,
        StoreExecutorError::Store(CoreError::ErasureContainmentUnavailable)
    );
    let recorded = host
        .command_sender()
        .and_then(|mut commands| commands.records_timeline(timeline));
    if unvouched && recorded == Ok(false) {
        StoreExecutorError::Store(CoreError::TimelineNotFound(timeline))
    } else {
        refusal
    }
}

#[inline(never)]
fn execute_read_page_command(
    state: &mut ExecutorState,
    timeline: TimelineId,
    range: SeqRange,
    bounds: EventReadBounds,
    expected_generation: Option<ErasureReferenceV1>,
    reply: oneshot::Sender<Result<ProtectedReadPage, StoreExecutorError>>,
) {
    let result = match &mut state.store {
        ExecutorStore::Host(host, _) => host
            .read_fenced(|sender| {
                sender.read_bounded_at_generation(timeline, range, bounds, expected_generation)
            })
            .map(|(events, generation)| ProtectedReadPage {
                events,
                generation: Some(generation),
            })
            .map_err(|error| page_refusal(host, timeline, error)),
        #[cfg(test)]
        ExecutorStore::Generic(store) => store
            .read_bounded(timeline, range, bounds)
            .map(|events| ProtectedReadPage {
                events,
                generation: None,
            })
            .map_err(StoreExecutorError::Store),
        #[cfg(test)]
        ExecutorStore::Gateway(store) => store
            .event_store()
            .read_bounded(timeline, range, bounds)
            .map(|events| ProtectedReadPage {
                events,
                generation: None,
            })
            .map_err(StoreExecutorError::Store),
    };
    drop(reply.send(result));
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod read_page_coverage_tests {
    use super::*;
    use pos_core::{ConsentAuthorityOriginV1, ErasureContainmentGateV1};
    use pos_store::memory::MemoryStore;

    fn page_range() -> SeqRange {
        SeqRange {
            from: Seq::from_u64(1),
            to: None,
        }
    }

    fn page_bounds() -> EventReadBounds {
        EventReadBounds::new(1024, 128, 64, 2)
    }

    #[tokio::test]
    async fn test_store_variants_return_pages_and_propagate_read_errors(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        for gateway_store in [false, true] {
            let mut store = MemoryStore::new();
            let executor = if gateway_store {
                assert!(store
                    .bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))
                    .is_ok());
                StoreExecutor::new_with_geo_location_admission(
                    store,
                    crate::serving_permit(&ConsentAuthority::new(
                        ConsentAuthorityOriginV1::Unshared,
                    )),
                )
            } else {
                StoreExecutor::new(Box::new(store))
            };
            let Ok(timeline) = executor.create("read-page-coverage".to_owned(), None).await else {
                return Err("expected test Timeline creation".into());
            };
            let Ok(page) = executor
                .read_page(timeline.id(), page_range(), page_bounds(), None)
                .await
            else {
                return Err("expected an empty test-store page".into());
            };
            assert!(page.events.is_empty());
            assert_eq!(page.generation, None);

            assert!(matches!(
                executor
                    .read_page(TimelineId::new(), page_range(), page_bounds(), None)
                    .await,
                Err(StoreExecutorError::Store(_))
            ));
            drop(executor);
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_owntracks_test_store_answers_the_protected_head(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut store = MemoryStore::new();
        store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        let timeline = store.create_timeline("owntracks-protected-head")?;
        let executor = StoreExecutor::new_with_owntracks_ingress(
            store,
            [0; 32],
            crate::serving_permit(&ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)),
        );

        assert!(matches!(
            executor.protected_logical_head(timeline.id()).await,
            Ok(head) if head == Seq::ZERO
        ));
        drop(executor);
        Ok(())
    }

    #[test]
    fn expired_read_page_reports_deadline() {
        // An expired queued command is a scheduler fault state, so inject it here.
        let (reply, result) = oneshot::channel();
        expire_command(Command::Read {
            timeline: TimelineId::new(),
            range: page_range(),
            bounds: page_bounds(),
            expected_generation: None,
            reply,
        });
        assert!(matches!(
            result.blocking_recv(),
            Ok(Err(StoreExecutorError::DeadlineExceeded))
        ));
    }
}

fn execute_append_command(
    state: &mut ExecutorState,
    timeline: TimelineId,
    drafts: &[EventDraft],
    maximum: Option<u64>,
    reply: oneshot::Sender<Result<Vec<Event>, StoreExecutorError>>,
) {
    let result = match maximum {
        Some(maximum) => state
            .store
            .execute(
                |host| {
                    host.command_sender()
                        .and_then(|mut sender| sender.append_bounded(timeline, drafts, maximum))
                },
                |store| store.append_bounded(timeline, drafts, maximum),
            )
            .and_then(|events| {
                events.ok_or_else(|| CoreError::Storage("event limit reached".to_owned()))
            }),
        None => state.store.execute(
            |host| {
                host.command_sender()
                    .and_then(|mut sender| sender.append(timeline, drafts))
            },
            |store| store.append(timeline, drafts),
        ),
    };
    send_store_result(reply, result);
}

fn execute_admit_action_command(
    state: &mut ExecutorState,
    context: &ActionCommandContext<'_>,
    reply: oneshot::Sender<
        Result<(AdmittedAction, GatewayAuthorizationDecision), ActionCommandError>,
    >,
) {
    match &mut state.store {
        ExecutorStore::Host(host, _) => execute_host_action_admission(host, context, reply),
        // Test-only stores expose no admission port, so they fail closed
        // instead of offering an append path outside host admission.
        #[cfg(test)]
        ExecutorStore::Generic(_) | ExecutorStore::Gateway(_) => {
            drop(reply.send(Err(ActionCommandError::Unadmitted(
                UnadmittedActionV1::NoAdmissionPort,
            ))));
        }
    }
}

fn with_host_action_fence<T>(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    mut action: impl FnMut(
        &mut pos_runtime::ErasureCommandSenderV1<'_>,
    ) -> Result<T, ActionCommandError>,
) -> Result<T, ActionCommandError> {
    let mut result = Err(host_action_error(ErasureHostErrorV1::RecoveryUnavailable));
    let fence_result = host
        .command_sender()
        .map_err(host_action_error)
        .and_then(|mut sender| {
            let mut effect = |sender: &mut pos_runtime::ErasureCommandSenderV1<'_>| {
                result = action(sender);
            };
            sender
                .with_protected_effect_fence(
                    timeline,
                    ErasureProtectedOperationV1::ProposedAction,
                    &mut effect,
                )
                .map_err(host_action_error)
        });
    fence_result?;
    result
}

/// Persist the decision's authority, recheck authorization, then admit the
/// action through the host-owned admission port inside the Timeline's
/// `ProposedAction` erasure fence.
///
/// The whole sequence runs as one store-worker command under the Gateway
/// commit fence, so no other store command or authority replacement
/// interleaves between the authority persistence, the commit-fence
/// reauthorization, the fence publication, the owning `ActionApprover`, and
/// the atomic commit.
fn execute_host_action_admission(
    host: &mut ErasureExecutionHostV1,
    context: &ActionCommandContext<'_>,
    reply: oneshot::Sender<
        Result<(AdmittedAction, GatewayAuthorizationDecision), ActionCommandError>,
    >,
) {
    drop(reply.send(admit_host_action(host, context)));
}

/// The #319 admission sequence of [`execute_host_action_admission`]; a
/// simulated action runs it inside its own commit command (ADR-141 P14).
fn admit_host_action(
    host: &mut ErasureExecutionHostV1,
    context: &ActionCommandContext<'_>,
) -> Result<(AdmittedAction, GatewayAuthorizationDecision), ActionCommandError> {
    let result = open_action_fence(host, context.timeline)
        .and_then(|()| persisted_action_authority(host, context.authorization, context.decision))
        .and_then(|authority| {
            with_host_action_fence(host, context.timeline, |sender| {
                reauthorize_action(context.authorization, context.decision, context.clock).and_then(
                    |decision| {
                        admission_state(sender, context.timeline).and_then(
                            |(owned_head, logical_head)| {
                                if context.live_refused {
                                    return refused_row_action(sender, context, &decision)
                                        .map(|action| (action, decision));
                                }
                                let admission = GatewayActionAdmission {
                                    registry: context.registry,
                                    authorization: context.authorization,
                                    authority: &authority,
                                    decision: &decision,
                                    proposal: context.proposal,
                                    attempt: context.attempt,
                                    timeline: context.timeline,
                                    logical_head,
                                    remaining_event_budget: context
                                        .maximum
                                        .saturating_sub(owned_head),
                                };
                                sender
                                    .with_scheduled_admission(|ports| admission.admit(ports))
                                    .map_err(host_action_error)
                                    .and_then(|admitted| {
                                        admitted
                                            .map_err(|error| commit_fence_refusal(&decision, error))
                                    })
                                    .and_then(|admitted| {
                                        committed_action(sender, context.timeline, &admitted)
                                    })
                                    .map(|action| (action, decision))
                            },
                        )
                    },
                )
            })
        });
    retain_admitted_action_release(context, &result);
    result
}

/// The answer on a route whose live row is refused: the action of an exact
/// retry, else the refusal. No approver runs.
fn refused_row_action(
    sender: &mut pos_runtime::ErasureCommandSenderV1<'_>,
    context: &ActionCommandContext<'_>,
    decision: &GatewayAuthorizationDecision,
) -> Result<AdmittedAction, ActionCommandError> {
    let request = (context.timeline, context.proposal, context.attempt);
    simulated_action::retained_retry(sender, decision, request).and_then(|retained| {
        retained.ok_or(ActionCommandError::Unadmitted(
            UnadmittedActionV1::LiveRowRefused,
        ))
    })
}

/// Prove the Timeline's erasure fence admits the action before the authority
/// persistence writes anything to a shared store.
fn open_action_fence(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
) -> Result<(), ActionCommandError> {
    with_host_action_fence(host, timeline, |_sender| Ok(()))
        .or_else(|error| refused_action_fence(host, timeline, error))
}

/// The Timelines the host records.
pub(super) fn sender_timelines(
    sender: &mut ErasureReadSenderV1<'_>,
) -> Result<Vec<Timeline>, ErasureHostErrorV1> {
    sender.timelines()
}

/// Type a refused fence for a Timeline outside the classified inventory as
/// its stable not-found error; any other refusal keeps its own error.
///
/// The fence cannot tell an unknown Timeline from an unavailable one, so the
/// inventory is consulted only on this failure path. The caller is already
/// authorized for this Timeline, so the distinction enumerates nothing an
/// unauthorized caller could observe.
fn refused_action_fence(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    refusal: ActionCommandError,
) -> Result<(), ActionCommandError> {
    let not_found = ActionCommandError::Executor(StoreExecutorError::Store(
        CoreError::TimelineNotFound(timeline),
    ));
    host.read_fenced(sender_timelines)
        .map_err(fenced_action_error)
        .map(|timelines| {
            timelines
                .iter()
                .find(|known| known.id() == timeline)
                .and(Some(refusal))
                .unwrap_or(not_found)
        })
        .and_then(Err)
}

/// Persist the authority chain behind the decision before the Timeline's
/// erasure fence opens, in the same store command as the admission.
fn persisted_action_authority(
    host: &mut ErasureExecutionHostV1,
    authorization: &GatewayAuthorization,
    decision: &GatewayAuthorizationDecision,
) -> Result<(Hash, PersistedAuthorityV1), ActionCommandError> {
    host.command_sender()
        .and_then(|mut sender| {
            sender.with_scheduled_admission(|ports| {
                action_admission::persist_authority(authorization, decision, ports)
            })
        })
        .map_err(host_action_error)
        .and_then(|persisted| persisted.map_err(ActionCommandError::Admission))
}

/// The metadata of an existing Timeline, or its stable not-found error.
fn action_timeline(
    sender: &mut pos_runtime::ErasureCommandSenderV1<'_>,
    timeline: TimelineId,
) -> Result<Timeline, ActionCommandError> {
    sender
        .timeline(timeline)
        .map_err(host_action_error)
        .and_then(|metadata| {
            metadata.ok_or(ActionCommandError::Executor(StoreExecutorError::Store(
                CoreError::TimelineNotFound(timeline),
            )))
        })
}

/// The owned Event count and Logical Head of an existing Timeline.
fn admission_state(
    sender: &mut pos_runtime::ErasureCommandSenderV1<'_>,
    timeline: TimelineId,
) -> Result<(u64, Seq), ActionCommandError> {
    action_timeline(sender, timeline).and_then(|metadata| {
        sender
            .logical_head(timeline)
            .map_err(host_action_error)
            .map(|logical_head| (metadata.head.as_u64(), logical_head))
    })
}

/// Read the committed Event the authoritative receipt names.
fn committed_action(
    sender: &mut pos_runtime::ErasureCommandSenderV1<'_>,
    timeline: TimelineId,
    admitted: &HumanActionReceiptV1,
) -> Result<AdmittedAction, ActionCommandError> {
    committed_receipt_action(sender, timeline, admitted.receipt(), admitted.recovered())
}

/// Read the committed Event `receipt` names; `recovered` marks a retained
/// receipt of an exact retry.
fn committed_receipt_action(
    sender: &mut pos_runtime::ErasureCommandSenderV1<'_>,
    timeline: TimelineId,
    receipt: &PipelineCommitReceiptV1,
    recovered: bool,
) -> Result<AdmittedAction, ActionCommandError> {
    receipt
        .committed_events()
        .first()
        .ok_or(ActionCommandError::unavailable())
        .and_then(|committed| committed_event(sender, timeline, committed.event_id()))
        .map(|event| AdmittedAction::new(receipt.clone(), event, recovered))
}

/// Read the committed Event `event` of `timeline`.
fn committed_event(
    sender: &mut pos_runtime::ErasureCommandSenderV1<'_>,
    timeline: TimelineId,
    event: EventId,
) -> Result<Event, ActionCommandError> {
    sender
        .event_by_id(timeline, event)
        .map_err(committed_read_failure)
        .and_then(|found| found.ok_or(ActionCommandError::unavailable()))
}

/// The answer to a failed read of a committed Event: a stale mode binding
/// keeps its own answer, any other failure leaves the commit indeterminate.
const fn committed_read_failure(error: ErasureHostErrorV1) -> ActionCommandError {
    match error {
        ErasureHostErrorV1::ModeBindingStale => stale_binding_error(),
        _ => ActionCommandError::unavailable(),
    }
}

/// A stale mode binding refused the command.
const fn stale_binding_error() -> ActionCommandError {
    ActionCommandError::Executor(StoreExecutorError::Store(CoreError::ModeBindingStale))
}

fn publish_action_notice(
    bus: &broadcast::Sender<EventNotice>,
    timeline: TimelineId,
    event: &Event,
) {
    drop(bus.send(EventNotice {
        timeline_id: timeline.to_string(),
        event_id: event.id.to_string(),
        entity_id: event.entity.to_string(),
        event_type: event.event_type.as_str().to_owned(),
        seq: event.seq.as_u64(),
    }));
}

/// Record the audit of an admitted action and announce a new commit.
///
/// A recovered duplicate is audited again but not re-announced, because its
/// Event was announced when it committed.
fn retain_admitted_action_release(
    context: &ActionCommandContext<'_>,
    result: &Result<(AdmittedAction, GatewayAuthorizationDecision), ActionCommandError>,
) {
    if let Ok((action, decision)) = result {
        context
            .authorization
            .record_audit_synchronously(decision.audit().with_event_id(action.event().id));
        if !action.duplicate() {
            publish_action_notice(context.bus, context.timeline, action.event());
        }
    }
}

/// Type a store refusal at the commit fence. A revocation or expiry the
/// store composed from the persisted authority chain is a pending authority
/// denial of the decision just rechecked; the Gateway records its evidence in
/// a separate store command after it releases the commit fence. Every other
/// refusal keeps its own error.
fn commit_fence_refusal(
    decision: &GatewayAuthorizationDecision,
    error: HumanActionAdmissionErrorV1,
) -> ActionCommandError {
    match error {
        HumanActionAdmissionErrorV1::NotAdmitted(outcome) => commit_fence_authority(&outcome)
            .and_then(|(authority, safe_error)| {
                GatewayAuthorization::deny_at_commit_fence(decision, authority, safe_error)
            })
            .map_or_else(
                || ActionCommandError::Admission(HumanActionAdmissionErrorV1::NotAdmitted(outcome)),
                |pending| {
                    ActionCommandError::Authorization(GatewayAuthorizationError::Denied(pending))
                },
            ),
        other => ActionCommandError::Admission(other),
    }
}

/// The AUD1 outcome and safe-error code of a store outcome that denies the
/// operation's authority; `None` for every other outcome. The match has no
/// wildcard, so a new `PipelineOutcomeV1` variant fails to compile until it
/// is classified here.
pub(crate) const fn commit_fence_authority(
    outcome: &PipelineOutcomeV1,
) -> Option<(AuthorizationOutcomeV1, Option<AuthorityErrorV1>)> {
    match outcome {
        PipelineOutcomeV1::AuthorityRevoked => Some((
            AuthorizationOutcomeV1::RevokedAtFence,
            Some(AuthorityErrorV1::RevokedAtFence),
        )),
        PipelineOutcomeV1::AuthorityExpired => Some((AuthorizationOutcomeV1::Expired, None)),
        PipelineOutcomeV1::PolicyIndeterminate
        | PipelineOutcomeV1::Rejected
        | PipelineOutcomeV1::InvalidObservation
        | PipelineOutcomeV1::ResourceExhausted
        | PipelineOutcomeV1::InvalidPluginResult
        | PipelineOutcomeV1::InvalidProviderResult
        | PipelineOutcomeV1::DomainConflict
        | PipelineOutcomeV1::AdmissionConflict
        | PipelineOutcomeV1::Committed(_)
        | PipelineOutcomeV1::RecoveredDuplicate(_)
        | PipelineOutcomeV1::InvalidDependencyDeclaration
        | PipelineOutcomeV1::DependencySetExhausted
        | PipelineOutcomeV1::ModeBindingStale => None,
    }
}

fn reauthorize_action(
    authorization: &GatewayAuthorization,
    decision: &GatewayAuthorizationDecision,
    clock: fn() -> WallTime,
) -> Result<GatewayAuthorizationDecision, ActionCommandError> {
    let mut request = decision.request().clone();
    request.at_time = clock();
    authorization
        .authorize(request)
        .map_err(ActionCommandError::Authorization)
}

fn host_action_error(error: ErasureHostErrorV1) -> ActionCommandError {
    ActionCommandError::Executor(StoreExecutorError::Store(host_error_to_core(error)))
}

fn fenced_action_error(error: consent_read::FencedReadErrorV1) -> ActionCommandError {
    ActionCommandError::Executor(StoreExecutorError::Store(consent_read::core_error(error)))
}

#[cfg(test)]
fn execute_append_identified_command(
    state: &mut ExecutorState,
    timeline: TimelineId,
    identity: AppendIdentity,
    intent: AppendIntent,
    maximum: u64,
    reply: oneshot::Sender<Result<Option<AppendOrDuplicateOutcome>, StoreExecutorError>>,
) {
    let host_intent = intent.clone();
    send_store_result(
        reply,
        state.store.execute(
            |host| {
                host.command_sender().and_then(|mut sender| {
                    sender.append_intent_or_duplicate_bounded(
                        timeline,
                        identity,
                        host_intent,
                        maximum,
                    )
                })
            },
            |store| store.append_intent_or_duplicate_bounded(timeline, identity, intent, maximum),
        ),
    );
}

#[cfg(test)]
fn execute_get_timeline_command(
    state: &mut ExecutorState,
    timeline: TimelineId,
    reply: oneshot::Sender<Result<Option<Timeline>, StoreExecutorError>>,
) {
    send_store_result(
        reply,
        state.store.execute(
            |host| {
                host.read_sender()
                    .and_then(|mut sender| sender.timeline(timeline))
            },
            |store| store.get_timeline(timeline),
        ),
    );
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    trait TestResultExt<T, E> {
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error + Send + Sync>>;
        fn test_err(self) -> Result<E, Box<dyn std::error::Error + Send + Sync>>;
        fn test_value(self) -> T;
    }

    impl<T, E: std::fmt::Debug> TestResultExt<T, E> for Result<T, E> {
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error + Send + Sync>> {
            self.map_err(|error| format!("unexpected error: {error:?}").into())
        }

        fn test_err(self) -> Result<E, Box<dyn std::error::Error + Send + Sync>> {
            self.err().ok_or_else(|| "expected an error".into())
        }

        fn test_value(self) -> T {
            self.unwrap_or_else(|error| {
                std::panic::resume_unwind(Box::new(format!("unexpected test error: {error:?}")))
            })
        }
    }

    async fn receive_scheduler_trace(
        records: Arc<Mutex<std::sync::mpsc::Receiver<super::SchedulerTrace>>>,
    ) -> Result<super::SchedulerTrace, String> {
        tokio::task::spawn_blocking(move || {
            records
                .lock()
                .map_err(|_| "scheduler trace receiver poisoned".to_owned())?
                .recv_timeout(Duration::from_secs(5))
                .map_err(|error| format!("scheduler trace receive failed: {error}"))
        })
        .await
        .map_err(|error| format!("scheduler trace task failed: {error}"))?
    }

    trait TestOptionExt<T> {
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error + Send + Sync>>;
        fn test_value(self) -> T;
    }

    impl<T> TestOptionExt<T> for Option<T> {
        fn test_ok(self) -> Result<T, Box<dyn std::error::Error + Send + Sync>> {
            self.ok_or_else(|| "expected a value".into())
        }

        fn test_value(self) -> T {
            self.unwrap_or_else(|| std::panic::resume_unwind(Box::new("expected a value")))
        }
    }

    use super::ActionAttemptRequest;
    use super::{
        execute_admit_action_command, execute_append_command, prepare_owntracks_ingress,
        ActionCommand, ActionCommandContext, ActionCommandError, AuthorizedActionContext, Command,
        ExecutorState, ExecutorStore, GatewayExecutorStore, OwnTracksRateLimiter,
        RevokeConsentCommand, UnadmittedActionV1, WorkerCommandV1,
    };
    use crate::authorization::{
        test_authorization_for, GatewayAuthorizationDecision, GatewayAuthorizationRequest,
    };
    use pos_core::{
        clock::WallTime,
        event::{Event, EventDraft},
        geo_admission::{GeoLocationAdmissionInputV1, GeoLocationAdmissionRequestV1},
        store::{
            AppendDedupKey, AppendDedupScope, AppendIdentity, AppendIntent, EventReadBounds,
            EventStore, SeqRange,
        },
        timeline::Timeline,
        CanonicalBytes, ConsentAuthority, ConsentAuthorityOriginV1, ConsentGate,
        ConsentGrantPolicyV1, ConsentRevokedV1, CoreError, EntityId, ErasureHostErrorV1, Kind,
        OwnTracksIngressRateKeyV1, ProposedAction, TimelineId,
    };
    use pos_runtime::{ErasureExecutionHostV1, PluginRegistry};
    use pos_store::memory::MemoryStore;
    use std::{
        collections::HashMap,
        num::NonZeroUsize,
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };
    use tokio::sync::broadcast;

    struct RecordingBoundedStore {
        calls: Arc<Mutex<Vec<(TimelineId, usize, u64)>>>,
        outcome: Option<Vec<Event>>,
    }

    fn action_context<'a>(
        timeline: TimelineId,
        registry: &'a PluginRegistry,
        fixture: &'a (
            Arc<crate::authorization::GatewayAuthorization>,
            GatewayAuthorizationDecision,
            ProposedAction,
        ),
        bus: &'a broadcast::Sender<crate::EventNotice>,
    ) -> ActionCommandContext<'a> {
        ActionCommandContext {
            timeline,
            registry,
            proposal: &fixture.2,
            authorization: &fixture.0,
            decision: &fixture.1,
            bus,
            attempt: ActionAttemptRequest::new(Some("executor-test"), None),
            maximum: 1,
            clock: WallTime::now,
            live_refused: false,
        }
    }

    #[test]
    fn test_stores_without_an_admission_port_refuse_actions(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let timeline = TimelineId::new();
        let fixture = action_fixture(timeline)?;
        let registry = PluginRegistry::new();
        let bus = broadcast::channel(1).0;
        let context = action_context(timeline, &registry, &fixture, &bus);
        for store in [
            ExecutorStore::Gateway(GatewayExecutorStore::GeoLocation(Box::new(
                MemoryStore::new(),
            ))),
            ExecutorStore::Generic(Box::new(MemoryStore::new())),
        ] {
            let mut state = ExecutorState {
                store,
                owntracks_owner_key: None,
                owntracks_rate_limiter: OwnTracksRateLimiter {
                    buckets: HashMap::new(),
                },
            };
            let (reply, result) = tokio::sync::oneshot::channel();
            execute_admit_action_command(&mut state, &context, reply);
            assert!(matches!(
                result.blocking_recv().test_ok()?,
                Err(ActionCommandError::Unadmitted(
                    UnadmittedActionV1::NoAdmissionPort
                ))
            ));
        }
        Ok(())
    }

    #[test]
    fn poisoned_host_rejects_an_action_admission(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut host = ErasureExecutionHostV1::open_verified_empty(
            pos_store::StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )?;
        let timeline = host
            .command_sender()?
            .create_timeline("poisoned-action-host")?
            .id();
        let panic_result = {
            let mut sender = host.command_sender()?;
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _result = sender.with_protected_effect_fence(
                    timeline,
                    super::ErasureProtectedOperationV1::ProposedAction,
                    &mut |_sender| std::panic::resume_unwind(Box::new("poison this test host")),
                );
            }))
        };
        assert!(panic_result.is_err());

        let fixture = action_fixture(timeline)?;
        let registry = PluginRegistry::new();
        let bus = broadcast::channel(1).0;
        let context = action_context(timeline, &registry, &fixture, &bus);
        let mut state = ExecutorState {
            store: ExecutorStore::Host(Box::new(host), None),
            owntracks_owner_key: None,
            owntracks_rate_limiter: OwnTracksRateLimiter {
                buckets: HashMap::new(),
            },
        };

        let (reply, receiver) = tokio::sync::oneshot::channel();
        execute_admit_action_command(&mut state, &context, reply);
        assert!(receiver.blocking_recv().test_ok()?.is_err());
        Ok(())
    }

    #[test]
    fn hosted_identified_append_and_timeline_reads_use_the_host_senders(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut host = ErasureExecutionHostV1::open_verified_empty(
            pos_store::StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )?;
        let timeline = host
            .command_sender()?
            .create_timeline("hosted-identified-append")?
            .id();
        let mut state = ExecutorState {
            store: ExecutorStore::Host(Box::new(host), None),
            owntracks_owner_key: None,
            owntracks_rate_limiter: OwnTracksRateLimiter {
                buckets: HashMap::new(),
            },
        };

        let (reply, result) = tokio::sync::oneshot::channel();
        super::execute_get_timeline_command(&mut state, timeline, reply);
        let found = result.blocking_recv().test_ok()?.test_ok()?;
        assert_eq!(found.as_ref().map(Timeline::id), Some(timeline));

        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("hosted.identified"),
            CanonicalBytes::from_static(b"identified"),
        );
        let identity = AppendIdentity::new(
            AppendDedupKey::from_keyed_hash([41; 32]),
            AppendDedupScope::from_keyed_hash([42; 32]),
        );
        let (reply, result) = tokio::sync::oneshot::channel();
        super::execute_append_identified_command(
            &mut state,
            timeline,
            identity,
            AppendIntent::new(&draft),
            8,
            reply,
        );
        let outcome = result.blocking_recv().test_ok()?.test_ok()?;
        assert!(matches!(
            outcome,
            Some(pos_core::store::AppendOrDuplicateOutcome::Appended(_))
        ));
        Ok(())
    }

    impl EventStore for RecordingBoundedStore {
        fn create_timeline(&mut self, _name: &str) -> Result<Timeline, CoreError> {
            Err(CoreError::Storage(
                "create_timeline must not be called".to_owned(),
            ))
        }

        fn append(
            &mut self,
            _timeline: TimelineId,
            _drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            Err(CoreError::Storage(
                "ordinary append must not be called when a ceiling is supplied".to_owned(),
            ))
        }

        fn append_bounded(
            &mut self,
            timeline: TimelineId,
            drafts: &[EventDraft],
            maximum: u64,
        ) -> Result<Option<Vec<Event>>, CoreError> {
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((timeline, drafts.len(), maximum));
            Ok(self.outcome.take())
        }

        fn read(&self, _timeline: TimelineId, _range: SeqRange) -> Result<Vec<Event>, CoreError> {
            Err(CoreError::Storage("read must not be called".to_owned()))
        }

        fn fork(
            &mut self,
            _parent: TimelineId,
            _at_seq: pos_core::Seq,
            _name: &str,
        ) -> Result<Timeline, CoreError> {
            Err(CoreError::Storage("fork must not be called".to_owned()))
        }

        fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
            Err(CoreError::Storage(
                "list_timelines must not be called".to_owned(),
            ))
        }

        fn get_timeline(&self, _timeline: TimelineId) -> Result<Option<Timeline>, CoreError> {
            Err(CoreError::Storage(
                "get_timeline must not be called by atomic bounded append".to_owned(),
            ))
        }
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn execute_append_command_uses_only_atomic_bounded_append_for_a_ceiling(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let timeline = TimelineId::new();
        let drafts = [
            EventDraft::new(
                EntityId::new(),
                Kind::new("world.action.v1"),
                CanonicalBytes::from_static(b"action"),
            ),
            EventDraft::new(
                EntityId::new(),
                Kind::new("society.signal"),
                CanonicalBytes::from_static(b"signal"),
            ),
        ];
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut state = ExecutorState {
            store: ExecutorStore::Generic(Box::new(RecordingBoundedStore {
                calls: Arc::clone(&calls),
                outcome: Some(Vec::new()),
            })),
            owntracks_owner_key: None,
            owntracks_rate_limiter: OwnTracksRateLimiter {
                buckets: HashMap::new(),
            },
        };
        let (reply, result) = tokio::sync::oneshot::channel();
        execute_append_command(&mut state, timeline, &drafts, Some(17), reply);
        assert!(result.blocking_recv().test_ok()?.test_ok()?.is_empty());
        assert_eq!(*calls.lock().test_ok()?, vec![(timeline, 2, 17)]);

        let rejected_calls = Arc::new(Mutex::new(Vec::new()));
        let mut rejected_state = ExecutorState {
            store: ExecutorStore::Generic(Box::new(RecordingBoundedStore {
                calls: Arc::clone(&rejected_calls),
                outcome: None,
            })),
            owntracks_owner_key: None,
            owntracks_rate_limiter: OwnTracksRateLimiter {
                buckets: HashMap::new(),
            },
        };
        let (reply, result) = tokio::sync::oneshot::channel();
        execute_append_command(&mut rejected_state, timeline, &drafts[..1], Some(23), reply);
        assert!(matches!(
            result.blocking_recv().test_ok()?,
            Err(super::StoreExecutorError::Store(CoreError::Storage(message)))
                if message == "event limit reached"
        ));
        assert_eq!(*rejected_calls.lock().test_ok()?, vec![(timeline, 1, 23)]);

        let (reply, result) = tokio::sync::oneshot::channel();
        execute_append_command(&mut rejected_state, timeline, &drafts[..1], None, reply);
        assert!(matches!(
            result.blocking_recv().test_ok()?,
            Err(super::StoreExecutorError::Store(CoreError::Storage(message)))
                if message == "ordinary append must not be called when a ceiling is supplied"
        ));

        let mut host = ErasureExecutionHostV1::open_verified_empty(
            pos_store::StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )?;
        let hosted_timeline = host
            .command_sender()?
            .create_timeline("unbounded-host-append")?
            .id();
        let mut hosted_state = ExecutorState {
            store: ExecutorStore::Host(Box::new(host), None),
            owntracks_owner_key: None,
            owntracks_rate_limiter: OwnTracksRateLimiter {
                buckets: HashMap::new(),
            },
        };
        let (reply, result) = tokio::sync::oneshot::channel();
        execute_append_command(
            &mut hosted_state,
            hosted_timeline,
            &drafts[..1],
            None,
            reply,
        );
        assert_eq!(result.blocking_recv().test_ok()?.test_ok()?.len(), 1);

        Ok(())
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn execute_consent_revocation_reports_a_lost_session_after_append(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut store = MemoryStore::new();
        store.bind_erasure_gate(Arc::new(pos_core::ErasureContainmentGateV1::new_test_open()))?;
        let timeline = store
            .create_timeline("lost-revocation-session")
            .test_ok()?
            .id();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        let grant = ConsentGrantPolicyV1 {
            subject_id: EntityId::new(),
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: pos_core::MODALITY_LOCATION,
            min_geo_resolution: 0,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 1,
            expiry_secs: 0,
            grant_seq: 1,
        };
        let _token = authority.record_grant_on_timeline(timeline, &grant);
        let revocation = ConsentRevokedV1 {
            subject_id: grant.subject_id,
            grantee_id: grant.grantee_id,
            grant_seq: grant.grant_seq,
            fence_seq: 1,
        };
        let reservation = authority
            .begin_revocation_on_timeline(timeline, &revocation)
            .test_ok()
            .test_value();
        authority
            .restore_from_history_entries(timeline, &[])
            .test_ok()?;
        store.bind_consent_authority(crate::serving_permit(&authority))?;
        let mut state = ExecutorState {
            store: ExecutorStore::Generic(Box::new(store)),
            owntracks_owner_key: None,
            owntracks_rate_limiter: OwnTracksRateLimiter {
                buckets: HashMap::new(),
            },
        };
        let (reply, result) = tokio::sync::oneshot::channel();
        Box::new(RevokeConsentCommand {
            timeline,
            revocation: (revocation, None),
            cleanup_scope: AppendDedupScope::from_keyed_hash([0; 32]),
            permit: crate::serving_permit(&authority),
            reservation,
            authority: authority.clone(),
            reply,
        })
        .run_on_worker(&mut state);
        assert!(matches!(
            result.blocking_recv().test_ok()?,
            Err(super::StoreExecutorError::Store(CoreError::Storage(message)))
                if message == "consent revocation session disappeared after append"
        ));
        Ok(())
    }

    /// Whether a blocking store reported entry within ten seconds, so a
    /// command that never reaches it fails instead of hanging.
    fn entered(receiver: &std::sync::mpsc::Receiver<()>) -> bool {
        receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .is_ok()
    }

    struct BlockingRootCountStore {
        inner: MemoryStore,
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    impl EventStore for BlockingRootCountStore {
        fn bind_erasure_gate(
            &mut self,
            gate: Arc<pos_core::ErasureContainmentGateV1>,
        ) -> Result<(), CoreError> {
            self.inner.bind_erasure_gate(gate)
        }

        fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
            self.inner.create_timeline(name)
        }

        fn append(
            &mut self,
            timeline: TimelineId,
            drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            self.inner.append(timeline, drafts)
        }

        fn read(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError> {
            self.inner.read(timeline, range)
        }

        fn fork(
            &mut self,
            parent: TimelineId,
            at_seq: pos_core::Seq,
            name: &str,
        ) -> Result<Timeline, CoreError> {
            self.inner.fork(parent, at_seq, name)
        }

        fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
            self.inner.list_timelines()
        }

        fn root_timeline_count_bounded(&self, maximum: usize) -> Result<usize, CoreError> {
            assert!(
                self.entered.send(()).is_ok(),
                "root-count observer is alive"
            );
            assert!(self.release.recv().is_ok(), "root-count release is alive");
            self.inner.root_timeline_count_bounded(maximum)
        }

        fn get_timeline(&self, timeline: TimelineId) -> Result<Option<Timeline>, CoreError> {
            self.inner.get_timeline(timeline)
        }

        fn append_intent_or_duplicate_bounded(
            &mut self,
            timeline: TimelineId,
            identity: AppendIdentity,
            intent: AppendIntent,
            max_owned_events: u64,
        ) -> Result<Option<pos_core::store::AppendOrDuplicateOutcome>, CoreError> {
            self.inner.append_intent_or_duplicate_bounded(
                timeline,
                identity,
                intent,
                max_owned_events,
            )
        }
    }

    struct BlockingCreateStore {
        inner: MemoryStore,
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
        create_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl EventStore for BlockingCreateStore {
        fn bind_erasure_gate(
            &mut self,
            gate: Arc<pos_core::ErasureContainmentGateV1>,
        ) -> Result<(), CoreError> {
            self.inner.bind_erasure_gate(gate)
        }

        fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
            if self
                .create_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                == 0
            {
                assert!(self.entered.send(()).is_ok(), "create observer is alive");
                assert!(self.release.recv().is_ok(), "create release is alive");
            }
            self.inner.create_timeline(name)
        }

        fn append(
            &mut self,
            timeline: TimelineId,
            drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            self.inner.append(timeline, drafts)
        }

        fn read(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError> {
            self.inner.read(timeline, range)
        }

        fn fork(
            &mut self,
            parent: TimelineId,
            at_seq: pos_core::Seq,
            name: &str,
        ) -> Result<Timeline, CoreError> {
            self.inner.fork(parent, at_seq, name)
        }

        fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
            self.inner.list_timelines()
        }

        fn root_timeline_count_bounded(&self, maximum: usize) -> Result<usize, CoreError> {
            self.inner.root_timeline_count_bounded(maximum)
        }

        fn get_timeline(&self, timeline: TimelineId) -> Result<Option<Timeline>, CoreError> {
            self.inner.get_timeline(timeline)
        }
    }

    struct OrderedStore {
        inner: MemoryStore,
        operations: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
        created_names: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        entered: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    impl EventStore for OrderedStore {
        fn bind_erasure_gate(
            &mut self,
            gate: Arc<pos_core::ErasureContainmentGateV1>,
        ) -> Result<(), CoreError> {
            self.inner.bind_erasure_gate(gate)
        }

        fn create_timeline(&mut self, name: &str) -> Result<Timeline, CoreError> {
            self.operations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push("create");
            self.created_names
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(name.to_owned());
            self.inner.create_timeline(name)
        }

        fn append(
            &mut self,
            timeline: TimelineId,
            drafts: &[EventDraft],
        ) -> Result<Vec<Event>, CoreError> {
            self.inner.append(timeline, drafts)
        }

        fn read(&self, timeline: TimelineId, range: SeqRange) -> Result<Vec<Event>, CoreError> {
            self.operations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push("read");
            self.inner.read(timeline, range)
        }

        fn fork(
            &mut self,
            parent: TimelineId,
            at_seq: pos_core::Seq,
            name: &str,
        ) -> Result<Timeline, CoreError> {
            self.inner.fork(parent, at_seq, name)
        }

        fn list_timelines(&self) -> Result<Vec<Timeline>, CoreError> {
            self.inner.list_timelines()
        }

        fn root_timeline_count_bounded(&self, maximum: usize) -> Result<usize, CoreError> {
            self.operations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push("root_count");
            assert!(
                self.entered.send(()).is_ok(),
                "root-count observer is alive"
            );
            assert!(self.release.recv().is_ok(), "root-count release is alive");
            self.inner.root_timeline_count_bounded(maximum)
        }

        fn get_timeline(&self, timeline: TimelineId) -> Result<Option<Timeline>, CoreError> {
            self.operations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push("read");
            self.inner.get_timeline(timeline)
        }
    }

    #[tokio::test]
    async fn shutdown_closes_executor_and_readiness_after_join() {
        let result = shutdown_closes_executor_and_readiness_after_join_impl().await;
        assert!(
            result.is_ok(),
            "shutdown_closes_executor_and_readiness_after_join failed: {result:?}"
        );
    }

    async fn shutdown_closes_executor_and_readiness_after_join_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let executor = super::StoreExecutor::new(Box::new(MemoryStore::new()));

        assert!(executor.is_ready());
        executor.shutdown().await.test_ok()?;
        assert!(!executor.is_ready());
        assert!(matches!(
            executor.create("after-shutdown".to_owned(), None).await,
            Err(super::StoreExecutorError::Closed)
        ));
        assert!(matches!(
            executor.shutdown().await,
            Err(super::StoreExecutorError::Closed)
        ));
        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn expired_queued_command_is_not_executed() {
        let result = expired_queued_command_is_not_executed_impl().await;
        assert!(
            result.is_ok(),
            "expired_queued_command_is_not_executed failed: {result:?}"
        );
    }

    /// A test store has no owner seam: an owned root is refused, never
    /// created unowned, and nothing is created.
    #[tokio::test]
    async fn a_test_store_refuses_an_owned_root(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let executor = super::StoreExecutor::new(Box::new(MemoryStore::new()));
        assert!(matches!(
            executor
                .create("owned".to_owned(), Some(EntityId::new()))
                .await,
            Err(super::StoreExecutorError::Store(CoreError::Storage(_)))
        ));
        assert!(matches!(executor.root_count(1).await, Ok(0)));
        executor.shutdown().await.test_ok()?;
        drop(executor);
        Ok(())
    }

    async fn expired_queued_command_is_not_executed_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let executor = super::StoreExecutor::new(Box::new(MemoryStore::new()));
        let (reply, result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::Create {
                    owner: None,
                    name: "expired".to_owned(),
                    reply,
                },
                Instant::now()
                    .checked_sub(std::time::Duration::from_secs(1))
                    .test_ok()?,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;

        assert!(matches!(
            result.await.test_ok()?,
            Err(super::StoreExecutorError::DeadlineExceeded)
        ));
        assert!(executor.create("fresh".to_owned(), None).await.is_ok());
        executor.shutdown().await.test_ok()?;
        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn queued_command_deadline_returns_before_worker_release() {
        let result = queued_command_deadline_returns_before_worker_release_impl().await;
        assert!(
            result.is_ok(),
            "queued_command_deadline_returns_before_worker_release failed: {result:?}"
        );
    }

    async fn queued_command_deadline_returns_before_worker_release_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let executor = super::StoreExecutor::spawn_with_deadlines_for_test(
            super::ExecutorStore::Generic(Box::new(BlockingRootCountStore {
                inner: MemoryStore::new(),
                entered: entered_sender,
                release: release_receiver,
            })),
            std::time::Duration::from_millis(25),
            std::time::Duration::from_secs(1),
        );
        let blocker = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.root_count(1).await })
        };
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        let started = std::time::Instant::now();
        let result = executor
            .read(
                TimelineId::new(),
                SeqRange::all(),
                EventReadBounds::new(1, 1, 1, 1),
            )
            .await;
        assert!(matches!(
            result,
            Err(super::StoreExecutorError::DeadlineExceeded)
        ));
        assert!(started.elapsed() < std::time::Duration::from_millis(250));

        release_sender.send(()).test_ok()?;
        assert!(blocker.await.test_ok()?.is_ok());
        executor.shutdown().await.test_ok()?;
        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn expired_queued_write_never_commits() {
        let result = expired_queued_write_never_commits_impl().await;
        assert!(
            result.is_ok(),
            "expired_queued_write_never_commits failed: {result:?}"
        );
    }

    async fn expired_queued_write_never_commits_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let create_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let executor = super::StoreExecutor::spawn_with_deadlines_for_test(
            super::ExecutorStore::Generic(Box::new(BlockingCreateStore {
                inner: MemoryStore::new(),
                entered: entered_sender,
                release: release_receiver,
                create_calls: std::sync::Arc::clone(&create_calls),
            })),
            std::time::Duration::from_millis(25),
            std::time::Duration::from_secs(1),
        );
        let first = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.create("first".to_owned(), None).await })
        };
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        assert!(matches!(
            executor.create("expired".to_owned(), None).await,
            Err(super::StoreExecutorError::DeadlineExceeded)
        ));
        release_sender.send(()).test_ok()?;
        assert!(first.await.test_ok()?.is_ok());
        executor.shutdown().await.test_ok()?;
        assert_eq!(create_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY
        );
        assert_eq!(
            executor.control.read_budget.available_permits(),
            super::READ_CAPACITY
        );
        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn started_write_returns_its_commit_outcome_after_deadline() {
        let result = started_write_returns_its_commit_outcome_after_deadline_impl().await;
        assert!(
            result.is_ok(),
            "started_write_returns_its_commit_outcome_after_deadline failed: {result:?}"
        );
    }

    async fn started_write_returns_its_commit_outcome_after_deadline_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let create_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let executor = super::StoreExecutor::spawn_with_deadlines_for_test(
            super::ExecutorStore::Generic(Box::new(BlockingCreateStore {
                inner: MemoryStore::new(),
                entered: entered_sender,
                release: release_receiver,
                create_calls: std::sync::Arc::clone(&create_calls),
            })),
            std::time::Duration::from_millis(25),
            std::time::Duration::from_secs(1),
        );
        let first = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.create("started".to_owned(), None).await })
        };
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        release_sender.send(()).test_ok()?;

        assert!(first.await.test_ok()?.is_ok());
        assert_eq!(create_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    fn assert_expired<T>(
        command: Command,
        receiver: tokio::sync::oneshot::Receiver<Result<T, super::StoreExecutorError>>,
    ) {
        super::expire_command(command);
        assert!(matches!(
            receiver.blocking_recv().test_value(),
            Err(super::StoreExecutorError::DeadlineExceeded)
        ));
    }

    fn assert_expired_action<T>(
        command: Command,
        receiver: tokio::sync::oneshot::Receiver<Result<T, ActionCommandError>>,
    ) {
        super::expire_command(command);
        assert!(matches!(
            receiver.blocking_recv().test_value(),
            Err(ActionCommandError::Executor(
                super::StoreExecutorError::DeadlineExceeded
            ))
        ));
    }

    fn action_fixture(
        timeline: TimelineId,
    ) -> Result<
        (
            Arc<crate::authorization::GatewayAuthorization>,
            GatewayAuthorizationDecision,
            ProposedAction,
        ),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        let actor = EntityId::new();
        let authorization = Arc::new(test_authorization_for(actor));
        let decision = authorization.authorize(GatewayAuthorizationRequest::action(
            actor,
            timeline,
            "world.action.v1",
            "world.action.v1.submit",
            WallTime::now(),
        ))?;
        let proposal = ProposedAction::new(
            Kind::new("world.action.v1"),
            actor,
            CanonicalBytes::from_static(b"payload"),
            Kind::new("world.action.v1.submit"),
        );
        Ok((authorization, decision, proposal))
    }

    #[test]
    fn expired_admission_commands_reply() {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::PrepareOwnTracksIngress {
                basic_handle: [1; 32],
                basic_secret: [2; 32],
                payload: CanonicalBytes::from_static(b"payload"),
                reply,
            },
            receiver,
        );

        let (reply, receiver) = tokio::sync::oneshot::channel();
        let request = GeoLocationAdmissionRequestV1::from_input(GeoLocationAdmissionInputV1::new(
            TimelineId::new(),
            EntityId::new(),
            CanonicalBytes::from_static(b"payload"),
            0,
            ([0; 32], 0, [0; 32]),
            (0, false, 0),
            ([0; 32], [0; 32]),
        ));
        assert_expired(Command::AdmitGeoLocation { request, reply }, receiver);
    }

    #[test]
    fn expired_root_commands_reply() {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::RootCount {
                host_roots: Vec::new(),
                maximum: 1,
                reply,
            },
            receiver,
        );

        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::Create {
                owner: None,
                name: "expired".to_owned(),
                reply,
            },
            receiver,
        );
    }

    #[test]
    fn expired_store_commands_reply() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::Purge {
                limit: NonZeroUsize::new(1).test_ok()?,
                reply,
            },
            receiver,
        );

        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::RemoveAppendIdentitiesBounded {
                scope: AppendDedupScope::from_keyed_hash([3; 32]),
                limit: NonZeroUsize::new(1).test_ok()?,
                reply,
            },
            receiver,
        );

        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(Command::PendingAppendIdentityCleanup { reply }, receiver);

        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::Append {
                timeline: TimelineId::new(),
                drafts: Vec::new(),
                maximum: None,
                reply,
            },
            receiver,
        );

        let (reply, receiver) = tokio::sync::oneshot::channel();
        let draft = EventDraft::new(
            EntityId::new(),
            Kind::new("expired"),
            CanonicalBytes::from_static(b"payload"),
        );
        assert_expired(
            Command::AppendIdentified {
                timeline: TimelineId::new(),
                identity: AppendIdentity::new(
                    AppendDedupKey::from_keyed_hash([1; 32]),
                    AppendDedupScope::from_keyed_hash([2; 32]),
                ),
                intent: AppendIntent::new(&draft),
                maximum: 1,
                reply,
            },
            receiver,
        );

        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::GetTimeline {
                timeline: TimelineId::new(),
                reply,
            },
            receiver,
        );

        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::ProtectedLogicalHead {
                timeline: TimelineId::new(),
                reply,
            },
            receiver,
        );

        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(Command::ErasureStatus { reply }, receiver);

        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(Command::Panic { reply }, receiver);

        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(Command::PanicRead { reply }, receiver);

        Ok(())
    }

    #[test]
    fn expired_action_commands_reply() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let timeline = TimelineId::new();
        let (authorization, decision, proposal) = action_fixture(timeline)?;
        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired_action(
            Command::Action(Box::new(ActionCommand {
                timeline,
                registry: Arc::new(PluginRegistry::new()),
                proposal,
                authorized: AuthorizedActionContext::new(
                    authorization,
                    decision,
                    broadcast::channel(1).0,
                ),
                attempt: ActionAttemptRequest::new(None, Some(1)),
                maximum: 1,
                reply,
            })),
            receiver,
        );
        Ok(())
    }

    #[test]
    fn expired_denial_evidence_command_replies_without_recording() {
        let timeline = TimelineId::new();
        let authorization = Arc::new(test_authorization_for(EntityId::new()));
        let Err(crate::authorization::GatewayAuthorizationError::Denied(pending)) = authorization
            .authorize(GatewayAuthorizationRequest::action(
                EntityId::new(),
                timeline,
                "world.action.v1",
                "world.action.v1.submit",
                WallTime::now(),
            ))
        else {
            std::panic::resume_unwind(Box::new("an unknown actor is denied"));
        };
        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::Action(Box::new(super::DenialEvidenceCommand {
                batch: authorization.admit_denial_record(pending).test_value(),
                authorization,
                reply,
            })),
            receiver,
        );
    }

    #[test]
    fn expired_authoring_context_snapshot_replies() {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::Action(Box::new(super::AuthoringContextSnapshotCommand { reply })),
            receiver,
        );
    }

    #[test]
    fn expired_authority_load_replies() {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::Action(Box::new(super::LoadAuthorityCommand {
                leaf_grant_id: pos_core::Hash::from_bytes([1; 32]),
                reply,
            })),
            receiver,
        );
    }

    #[test]
    fn expired_produced_under_lookup_replies() {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::Action(Box::new(super::ProducedUnderCommand {
                commit: Some((TimelineId::new(), pos_core::Seq::from_u64(1))),
                reply,
            })),
            receiver,
        );
    }

    #[test]
    fn expired_gateway_revision_replies() {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        let operation: super::RevisionOperationV1<()> = Box::new(|_port| Ok(()));
        assert_expired(
            Command::Action(Box::new(super::RevisionCommand { operation, reply })),
            receiver,
        );
    }

    /// A store that is not the erasure host records no execution-mode
    /// binding: neither the next commit nor a recorded one was produced
    /// under any.
    #[tokio::test]
    async fn a_store_without_a_mode_binding_produces_under_none(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let executor = super::StoreExecutor::new(Box::new(MemoryStore::new()));
        for commit in [None, Some((TimelineId::new(), pos_core::Seq::from_u64(1)))] {
            assert!(executor.produced_under(commit).await.test_ok()?.is_none());
        }
        executor.shutdown().await.test_ok()?;
        drop(executor);
        Ok(())
    }

    #[test]
    fn expired_action_receipt_purge_replies() {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        assert_expired(
            Command::Action(Box::new(super::PurgeActionReceiptsCommand {
                limit: NonZeroUsize::MIN,
                reply,
            })),
            receiver,
        );
    }

    #[test]
    fn action_error_helpers_cover_fail_closed_results() {
        assert!(matches!(
            ActionCommandError::from(super::StoreExecutorError::Unhealthy),
            ActionCommandError::Executor(super::StoreExecutorError::Unhealthy)
        ));
    }

    #[tokio::test]
    async fn stopped_executor_rejects_an_action_admission(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let executor = super::StoreExecutor::new(Box::new(MemoryStore::new()));
        executor.shutdown().await.test_ok()?;
        let timeline = TimelineId::new();
        let (authorization, decision, proposal) = action_fixture(timeline)?;

        let stopped = executor
            .admit_action(
                timeline,
                Arc::new(PluginRegistry::new()),
                proposal,
                AuthorizedActionContext::new(authorization, decision, broadcast::channel(1).0),
                ActionAttemptRequest::new(Some("stopped"), None),
                1,
            )
            .await;
        assert!(matches!(stopped, Err(ActionCommandError::Executor(_))));
        drop(executor);
        Ok(())
    }

    #[test]
    fn expired_consent_write_commands_reply() {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        let authority =
            pos_core::ConsentAuthority::new(pos_core::ConsentAuthorityOriginV1::Unshared);
        let timeline = TimelineId::new();
        let grant = ConsentGrantPolicyV1 {
            subject_id: EntityId::new(),
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: pos_core::MODALITY_LOCATION,
            min_geo_resolution: 1,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 0,
            expiry_secs: 0,
            grant_seq: 1,
        };
        let revocation = ConsentRevokedV1 {
            subject_id: grant.subject_id,
            grantee_id: grant.grantee_id,
            grant_seq: grant.grant_seq,
            fence_seq: 1,
        };
        let _token = authority.record_grant_on_timeline(timeline, &grant);
        let reservation = authority
            .begin_revocation_on_timeline(timeline, &revocation)
            .test_ok()
            .test_value();
        assert_expired(
            Command::Action(Box::new(RevokeConsentCommand {
                timeline,
                revocation: (revocation, None),
                cleanup_scope: AppendDedupScope::from_keyed_hash([0; 32]),
                permit: crate::serving_permit(&authority),
                reservation,
                authority: authority.clone(),
                reply,
            })),
            receiver,
        );
    }

    #[tokio::test]
    async fn cancelled_queued_revocation_finishes_before_protected_append() {
        let (observer, records) = super::SchedulerObserver::new(8);
        let records = Arc::new(Mutex::new(records));
        let (gate_sender, gate_receiver) = std::sync::mpsc::channel();
        observer.install_gate(gate_receiver);
        let mut store = MemoryStore::new();
        let timeline = store
            .create_timeline("queued-cancellation")
            .test_ok()
            .test_value()
            .id();
        let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
        store
            .bind_consent_authority(crate::serving_permit(&authority))
            .test_ok()
            .test_value();
        let executor = super::StoreExecutor::spawn_with_observer_for_test(
            super::ExecutorStore::Generic(Box::new(store)),
            Arc::clone(&observer),
        );
        let grant = ConsentGrantPolicyV1 {
            subject_id: EntityId::new(),
            grantee_id: EntityId::new(),
            purpose_digest: [0; 32],
            modalities: pos_core::MODALITY_LOCATION,
            min_geo_resolution: 1,
            fork_permitted: false,
            export_permitted: false,
            retention_days: 0,
            expiry_secs: 0,
            grant_seq: 1,
        };
        let token = authority.record_grant_on_timeline(timeline, &grant);
        let revocation = ConsentRevokedV1 {
            subject_id: grant.subject_id,
            grantee_id: grant.grantee_id,
            grant_seq: grant.grant_seq,
            fence_seq: 1,
        };
        let reservation = authority
            .begin_revocation_on_timeline(timeline, &revocation)
            .test_ok()
            .test_value();
        let permit = crate::serving_permit(&authority);
        let task = tokio::spawn({
            let (executor, authority) = (executor.clone(), authority.clone());
            async move {
                executor
                    .revoke_consent(
                        timeline,
                        (revocation, None),
                        AppendDedupScope::from_keyed_hash([0; 32]),
                        permit,
                        reservation,
                        authority,
                    )
                    .await
            }
        });

        let mut admitted = false;
        let mut drained = false;
        while !(admitted && drained) {
            let trace = receive_scheduler_trace(Arc::clone(&records))
                .await
                .test_ok()
                .test_value();
            match trace {
                super::SchedulerTrace::Admitted { .. } => admitted = true,
                super::SchedulerTrace::DrainCompleted { pending: 1, .. } => drained = true,
                super::SchedulerTrace::DrainCompleted { .. }
                | super::SchedulerTrace::Selected { .. } => {}
            }
        }
        task.abort();
        assert!(task.await.is_err());
        gate_sender.send(()).test_ok().test_value();
        let trace = receive_scheduler_trace(Arc::clone(&records))
            .await
            .test_ok()
            .test_value();
        assert!(matches!(trace, super::SchedulerTrace::Selected { .. }));

        let events = executor
            .read(
                timeline,
                SeqRange::all(),
                EventReadBounds::new(1024, 1024, 16, 8),
            )
            .await
            .test_ok()
            .test_value();
        assert_eq!(events.len(), 1);
        let mut protected_append_count = 0;
        assert_eq!(
            authority
                .with_token_fence(timeline, &token, 1, 0, &mut || protected_append_count += 1,),
            Err(pos_core::ConsentError::Revoked)
        );
        assert_eq!(protected_append_count, 0);
        executor.shutdown().await.test_ok().test_value();
        drop(executor);
    }

    #[tokio::test]
    async fn shutdown_timeout_retains_join_for_retry() {
        let result = shutdown_timeout_retains_join_for_retry_impl().await;
        assert!(
            result.is_ok(),
            "shutdown_timeout_retains_join_for_retry failed: {result:?}"
        );
    }

    async fn shutdown_timeout_retains_join_for_retry_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let store = BlockingRootCountStore {
            inner: MemoryStore::new(),
            entered: entered_sender,
            release: release_receiver,
        };
        let executor = super::StoreExecutor::spawn_with_deadlines_for_test(
            super::ExecutorStore::Generic(Box::new(store)),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_millis(20),
        );
        let count = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.root_count(1).await })
        };
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        assert!(matches!(
            executor.shutdown().await,
            Err(super::StoreExecutorError::DeadlineExceeded)
        ));
        release_sender.send(()).test_ok()?;
        assert!(count.await.test_ok()?.is_ok());
        executor.shutdown().await.test_ok()?;
        assert!(!executor.is_ready());

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn cancelled_shutdown_does_not_lose_worker_join_ownership() {
        let result = cancelled_shutdown_does_not_lose_worker_join_ownership_impl().await;
        assert!(
            result.is_ok(),
            "cancelled_shutdown_does_not_lose_worker_join_ownership failed: {result:?}"
        );
    }

    async fn cancelled_shutdown_does_not_lose_worker_join_ownership_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let store = BlockingRootCountStore {
            inner: MemoryStore::new(),
            entered: entered_sender,
            release: release_receiver,
        };
        let executor = super::StoreExecutor::spawn_with_deadlines_for_test(
            super::ExecutorStore::Generic(Box::new(store)),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        );
        let count = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.root_count(1).await })
        };
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        let shutdown = tokio::spawn({
            let executor = executor.clone();
            async move { executor.shutdown().await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        shutdown.abort();
        release_sender.send(()).test_ok()?;
        assert!(count.await.test_ok()?.is_ok());
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn shutdown_drains_commands_buffered_before_shutdown() {
        let result = shutdown_drains_commands_buffered_before_shutdown_impl().await;
        assert!(
            result.is_ok(),
            "shutdown_drains_commands_buffered_before_shutdown failed: {result:?}"
        );
    }

    async fn shutdown_drains_commands_buffered_before_shutdown_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let executor = super::StoreExecutor::spawn_with_deadlines_for_test(
            super::ExecutorStore::Generic(Box::new(BlockingRootCountStore {
                inner: MemoryStore::new(),
                entered: entered_sender,
                release: release_receiver,
            })),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        );
        let first = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.root_count(1).await })
        };
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let read_result = submit_get_timeline(&executor, deadline);
        let (create_reply, create_result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::Create {
                    owner: None,
                    name: "drained-write".to_owned(),
                    reply: create_reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;

        let shutdown = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.shutdown().await })
        };
        while executor.is_ready() {
            tokio::task::yield_now().await;
        }
        let (rejected_reply, _rejected_result) = tokio::sync::oneshot::channel();
        assert!(matches!(
            executor.try_submit(
                Command::Create {
                    owner: None,
                    name: "rejected-after-draining".to_owned(),
                    reply: rejected_reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            ),
            Err(super::StoreExecutorError::Closed)
        ));

        release_sender.send(()).test_ok()?;
        assert!(first.await.test_ok()?.is_ok());
        assert!(read_result.await.test_ok()?.is_ok());
        assert!(create_result.await.test_ok()?.is_ok());
        assert!(shutdown.await.test_ok()?.is_ok());
        assert!(!executor.is_ready());

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn in_flight_command_returns_its_commit_outcome_after_deadline() {
        let result = in_flight_command_returns_its_commit_outcome_after_deadline_impl().await;
        assert!(
            result.is_ok(),
            "in_flight_command_returns_its_commit_outcome_after_deadline failed: {result:?}"
        );
    }

    async fn in_flight_command_returns_its_commit_outcome_after_deadline_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let store = BlockingRootCountStore {
            inner: MemoryStore::new(),
            entered: entered_sender,
            release: release_receiver,
        };
        let executor = super::StoreExecutor::spawn_with_deadlines_for_test(
            super::ExecutorStore::Generic(Box::new(store)),
            std::time::Duration::from_millis(20),
            std::time::Duration::from_secs(1),
        );
        let count = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.root_count(1).await })
        };
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        release_sender.send(()).test_ok()?;

        assert!(count.await.test_ok()?.is_ok());
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn worker_panic_is_reported_as_unhealthy() {
        let result = worker_panic_is_reported_as_unhealthy_impl().await;
        assert!(
            result.is_ok(),
            "worker_panic_is_reported_as_unhealthy failed: {result:?}"
        );
    }

    async fn worker_panic_is_reported_as_unhealthy_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let executor = super::StoreExecutor::new(Box::new(MemoryStore::new()));

        let panic_result = executor.panic_for_test().await;
        assert!(
            matches!(panic_result, Err(super::StoreExecutorError::Unhealthy)),
            "panic result: {panic_result:?}"
        );
        assert!(!executor.is_ready());
        assert!(matches!(
            executor.create("unhealthy".to_owned(), None).await,
            Err(super::StoreExecutorError::Unhealthy)
        ));
        assert!(matches!(
            executor.shutdown().await,
            Err(super::StoreExecutorError::Unhealthy)
        ));
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY
        );
        assert_eq!(
            executor.control.read_budget.available_permits(),
            super::READ_CAPACITY
        );
        assert!(executor.control.join.lock().test_ok()?.is_none());

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn read_worker_panic_releases_read_admission_permit() {
        let result = read_worker_panic_releases_read_admission_permit_impl().await;
        assert!(
            result.is_ok(),
            "read_worker_panic_releases_read_admission_permit failed: {result:?}"
        );
    }

    async fn read_worker_panic_releases_read_admission_permit_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let executor = super::StoreExecutor::new(Box::new(MemoryStore::new()));

        let panic_result = executor.panic_read_for_test().await;
        assert!(matches!(
            panic_result,
            Err(super::StoreExecutorError::Unhealthy)
        ));
        assert!(matches!(
            executor.shutdown().await,
            Err(super::StoreExecutorError::Unhealthy)
        ));
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY
        );
        assert_eq!(
            executor.control.read_budget.available_permits(),
            super::READ_CAPACITY
        );

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn executor_reports_unhealthy_and_closed_submission_paths() {
        let result = executor_reports_unhealthy_and_closed_submission_paths_impl().await;
        assert!(
            result.is_ok(),
            "executor_reports_unhealthy_and_closed_submission_paths failed: {result:?}"
        );
    }

    #[test]
    fn worker_startup_fallbacks_mark_the_executor_unhealthy(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        super::register_worker(
            executor.control.as_ref(),
            Err(std::io::Error::other("injected worker spawn failure")),
        );
        assert!(matches!(
            executor.current_state(),
            super::LifecycleState::Unhealthy { .. }
        ));

        *executor.control.state.lock().test_ok()? = super::LifecycleState::Open;
        assert!(super::take_worker_runtime(
            executor.control.state.as_ref(),
            Err(std::io::Error::other("injected runtime failure")),
        )
        .is_none());
        assert!(matches!(
            executor.current_state(),
            super::LifecycleState::Unhealthy { .. }
        ));
        drop(executor);
        Ok(())
    }

    async fn executor_reports_unhealthy_and_closed_submission_paths_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        drop(receiver);
        assert!(matches!(
            executor.create("closed-channel".to_owned(), None).await,
            Err(super::StoreExecutorError::Closed)
        ));

        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        drop(executor);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        *executor.control.state.lock().test_ok()? = super::LifecycleState::Unhealthy {
            retryable_shutdown: false,
        };
        assert!(matches!(
            executor.create("unhealthy".to_owned(), None).await,
            Err(super::StoreExecutorError::Unhealthy)
        ));
        assert!(matches!(
            executor.shutdown().await,
            Err(super::StoreExecutorError::Unhealthy)
        ));

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn executor_recovers_poisoned_control_locks() {
        let result = executor_recovers_poisoned_control_locks_impl().await;
        assert!(
            result.is_ok(),
            "executor_recovers_poisoned_control_locks failed: {result:?}"
        );
    }

    async fn executor_recovers_poisoned_control_locks_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        let state = std::sync::Arc::clone(&executor.control.state);
        let _ = std::thread::spawn(move || {
            let _guard = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new("poison state lock for recovery test"));
        })
        .join()
        .test_err()?;

        assert!(executor.is_ready());
        let (reply, _result) = tokio::sync::oneshot::channel();
        assert!(executor
            .try_submit(
                Command::Create {
                    owner: None,
                    name: "poisoned-state".to_owned(),
                    reply,
                },
                Instant::now(),
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .is_ok());
        assert!(matches!(
            executor.shutdown().await,
            Err(super::StoreExecutorError::Closed)
        ));

        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        drop(executor);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = executor
                .control
                .join_task
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new("poison join-task lock for recovery test"));
        }))
        .test_err()?;
        assert!(matches!(
            executor.shutdown().await,
            Err(super::StoreExecutorError::Closed)
        ));

        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        drop(executor);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = executor
                .control
                .join
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new("poison join lock for recovery test"));
        }))
        .test_err()?;
        assert!(matches!(
            executor.shutdown().await,
            Err(super::StoreExecutorError::Closed)
        ));

        drop(executor);

        Ok(())
    }

    #[test]
    fn submission_and_join_helpers_recover_poisoned_ordinals() {
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        let control = std::sync::Arc::clone(&executor.control);
        assert!(std::thread::spawn(move || {
            let _guard = control
                .next_admission_ordinal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new("poison ordinal lock for test"));
        })
        .join()
        .is_err());
        let (reply, _result) = tokio::sync::oneshot::channel();
        assert!(executor
            .try_submit(
                Command::Create {
                    owner: None,
                    name: "poisoned-ordinal".to_owned(),
                    reply,
                },
                Instant::now(),
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .is_ok());
        drop(executor);

        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        let control = std::sync::Arc::clone(&executor.control);
        assert!(std::thread::spawn(move || {
            let _guard = control
                .join_task
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new("poison join-task lock for helper test"));
        })
        .join()
        .is_err());
        assert!(!executor.has_join_work());

        let control = std::sync::Arc::clone(&executor.control);
        assert!(std::thread::spawn(move || {
            let _guard = control
                .join
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new("poison join lock for helper test"));
        })
        .join()
        .is_err());
        assert!(!executor.has_join_work());
        drop(executor);
    }

    #[test]
    fn admission_ordinal_overflow_is_typed_and_releases_capacity() {
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        *executor.control.next_admission_ordinal.lock().test_value() = u64::MAX;
        let (reply, _result) = tokio::sync::oneshot::channel();
        assert!(matches!(
            executor.try_submit_with_admission_for_test(
                Command::Create {
                    owner: None,
                    name: "overflow".to_owned(),
                    reply,
                },
                Instant::now(),
                std::sync::Arc::new(super::CommandLifecycle::new()),
            ),
            Err(super::StoreExecutorError::Store(CoreError::Storage(message)))
                if message.contains("admission ordinal overflow")
        ));
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY
        );
        drop(executor);
    }

    #[test]
    fn closed_reply_maps_unhealthy_state_to_unhealthy_error() {
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        {
            let mut state = executor.control.state.lock().test_value();
            *state = super::LifecycleState::Unhealthy {
                retryable_shutdown: false,
            };
        }
        assert!(matches!(
            executor.reply_closed_error(),
            super::StoreExecutorError::Unhealthy
        ));
        drop(executor);
    }

    #[tokio::test]
    async fn executor_reaps_successful_and_panicked_join_handles() {
        let result = executor_reaps_successful_and_panicked_join_handles_impl().await;
        assert!(
            result.is_ok(),
            "executor_reaps_successful_and_panicked_join_handles failed: {result:?}"
        );
    }

    async fn executor_reaps_successful_and_panicked_join_handles_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        *executor.control.state.lock().test_ok()? = super::LifecycleState::Unhealthy {
            retryable_shutdown: false,
        };
        *executor.control.join.lock().test_ok()? = Some(std::thread::spawn(|| {}));
        assert!(matches!(
            executor.shutdown().await,
            Err(super::StoreExecutorError::Unhealthy)
        ));

        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        drop(executor);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        *executor.control.state.lock().test_ok()? = super::LifecycleState::Unhealthy {
            retryable_shutdown: false,
        };
        *executor.control.join.lock().test_ok()? = Some(std::thread::spawn(|| {
            std::panic::resume_unwind(Box::new("panic join for recovery test"));
        }));
        assert!(matches!(
            executor.shutdown().await,
            Err(super::StoreExecutorError::Unhealthy)
        ));

        drop(executor);

        Ok(())
    }

    #[test]
    fn worker_and_state_helpers_recover_poisoned_mutexes(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let state = std::sync::Arc::new(std::sync::Mutex::new(super::LifecycleState::Open));
        let poisoned = std::sync::Arc::clone(&state);
        std::thread::spawn(move || {
            let _guard = poisoned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new("poison lifecycle lock for helper test"));
        })
        .join()
        .test_err()?;
        super::set_lifecycle_state(state.as_ref(), super::LifecycleState::Closed);
        assert_eq!(
            *state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            super::LifecycleState::Closed
        );

        let lifecycle = std::sync::Arc::new(std::sync::Mutex::new(super::LifecycleState::Open));
        let poisoned = std::sync::Arc::clone(&lifecycle);
        std::thread::spawn(move || {
            let _guard = poisoned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new("poison worker lifecycle lock for helper test"));
        })
        .join()
        .test_err()?;
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        drop(sender);
        super::worker_loop(
            &lifecycle,
            std::sync::Arc::new(tokio::sync::Notify::new()),
            &mut receiver,
            super::ExecutorStore::Generic(Box::new(MemoryStore::new())),
            None,
            None,
        );
        assert_eq!(
            *lifecycle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            super::LifecycleState::Closed
        );

        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        let control = std::sync::Arc::clone(&executor.control);
        std::thread::spawn(move || {
            let _guard = control
                .join
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new("poison join lock for registration test"));
        })
        .join()
        .test_err()?;
        super::register_worker(executor.control.as_ref(), Ok(std::thread::spawn(|| {})));
        drop(executor);

        let draining_lifecycle =
            std::sync::Arc::new(std::sync::Mutex::new(super::LifecycleState::Open));
        let draining_shutdown = std::sync::Arc::new(tokio::sync::Notify::new());
        draining_shutdown.notify_one();
        let (_sender, mut draining_receiver) = tokio::sync::mpsc::channel(1);
        super::worker_loop(
            &draining_lifecycle,
            draining_shutdown,
            &mut draining_receiver,
            super::ExecutorStore::Generic(Box::new(MemoryStore::new())),
            None,
            None,
        );
        assert_eq!(
            *draining_lifecycle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            super::LifecycleState::Closed
        );

        Ok(())
    }

    #[test]
    fn drain_available_observes_closed_receiver() {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        drop(sender);
        let mut pending = Vec::new();
        assert!(matches!(
            super::drain_available(&mut receiver, &mut pending),
            super::QueueDrainOutcome::Disconnected
        ));
        assert!(pending.is_empty());
        drop(pending);
    }

    #[tokio::test]
    async fn disconnected_receiver_drains_pending_commands_through_scheduler() {
        let result = disconnected_receiver_drains_pending_commands_through_scheduler_impl().await;
        assert!(
            result.is_ok(),
            "disconnected_receiver_drains_pending_commands_through_scheduler failed: {result:?}"
        );
    }

    async fn disconnected_receiver_drains_pending_commands_through_scheduler_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(2);
        let (observer, records) = super::SchedulerObserver::new(8);
        let (gate_sender, gate_receiver) = std::sync::mpsc::channel();
        observer.install_gate(gate_receiver);
        let (read_reply, read_result) = tokio::sync::oneshot::channel();
        let (write_reply, write_result) = tokio::sync::oneshot::channel();
        let read_permit = std::sync::Arc::new(super::Semaphore::new(1))
            .try_acquire_owned()
            .test_ok()?;
        let read_global = std::sync::Arc::new(super::Semaphore::new(1))
            .try_acquire_owned()
            .test_ok()?;
        let write_global = std::sync::Arc::new(super::Semaphore::new(1))
            .try_acquire_owned()
            .test_ok()?;
        let read_lifecycle = std::sync::Arc::new(super::CommandLifecycle::new());
        let write_lifecycle = std::sync::Arc::new(super::CommandLifecycle::new());
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        sender
            .send(super::CommandEnvelope {
                deadline,
                lifecycle: read_lifecycle,
                class: super::CommandClass::Read,
                admission_ordinal: 0,
                global_permit: read_global,
                read_permit: Some(read_permit),
                command: Command::GetTimeline {
                    timeline: TimelineId::new(),
                    reply: read_reply,
                },
            })
            .await
            .test_ok()?;
        sender
            .send(super::CommandEnvelope {
                deadline,
                lifecycle: write_lifecycle,
                class: super::CommandClass::Write,
                admission_ordinal: 1,
                global_permit: write_global,
                read_permit: None,
                command: Command::Create {
                    owner: None,
                    name: "disconnected-write".to_owned(),
                    reply: write_reply,
                },
            })
            .await
            .test_ok()?;
        drop(sender);

        let lifecycle = std::sync::Arc::new(std::sync::Mutex::new(super::LifecycleState::Open));
        let worker_lifecycle = std::sync::Arc::clone(&lifecycle);
        let mut worker_store = super::ExecutorStore::Generic(Box::new(MemoryStore::new()));
        worker_store.bind_test_erasure_gate();
        let worker = tokio::task::spawn_blocking(move || {
            super::worker_loop(
                &worker_lifecycle,
                std::sync::Arc::new(tokio::sync::Notify::new()),
                &mut receiver,
                worker_store,
                None,
                Some(observer),
            );
        });

        assert!(matches!(
            records.recv().test_ok()?,
            super::SchedulerTrace::DrainCompleted {
                pending: 2,
                disconnected: true,
            }
        ));
        gate_sender.send(()).test_ok()?;
        assert!(read_result.await.test_ok()?.is_ok());
        assert!(write_result.await.test_ok()?.is_ok());
        worker.await.test_ok()?;
        assert_eq!(*lifecycle.lock().test_ok()?, super::LifecycleState::Closed);
        let selected = records
            .try_iter()
            .filter_map(|record| match record {
                super::SchedulerTrace::Selected { ordinal, .. } => Some(ordinal),
                super::SchedulerTrace::Admitted { .. }
                | super::SchedulerTrace::DrainCompleted { .. } => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(selected, vec![0, 1]);

        Ok(())
    }

    #[tokio::test]
    async fn expired_pending_read_releases_admission_permits_after_worker_sweep() {
        let result =
            expired_pending_read_releases_admission_permits_after_worker_sweep_impl().await;
        assert!(
            result.is_ok(),
            "expired_pending_read_releases_admission_permits_after_worker_sweep failed: {result:?}"
        );
    }

    async fn expired_pending_read_releases_admission_permits_after_worker_sweep_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let executor = super::StoreExecutor::spawn_with_deadlines_for_test(
            super::ExecutorStore::Generic(Box::new(BlockingRootCountStore {
                inner: MemoryStore::new(),
                entered: entered_sender,
                release: release_receiver,
            })),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        );
        let blocker = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.root_count(1).await })
        };
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        let (reply, result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::GetTimeline {
                    timeline: TimelineId::new(),
                    reply,
                },
                Instant::now()
                    .checked_sub(std::time::Duration::from_secs(1))
                    .test_ok()?,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY - 2
        );
        assert_eq!(
            executor.control.read_budget.available_permits(),
            super::READ_CAPACITY - 2
        );

        release_sender.send(()).test_ok()?;
        assert!(blocker.await.test_ok()?.is_ok());
        assert!(matches!(
            result.await.test_ok()?,
            Err(super::StoreExecutorError::DeadlineExceeded)
        ));
        executor.shutdown().await.test_ok()?;
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY
        );
        assert_eq!(
            executor.control.read_budget.available_permits(),
            super::READ_CAPACITY
        );

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn worker_unwind_releases_executing_and_pending_read_write_permits() {
        let result = worker_unwind_releases_executing_and_pending_read_write_permits_impl().await;
        assert!(
            result.is_ok(),
            "worker_unwind_releases_executing_and_pending_read_write_permits failed: {result:?}"
        );
    }

    async fn worker_unwind_releases_executing_and_pending_read_write_permits_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(3);
        let global_budget = std::sync::Arc::new(super::Semaphore::new(3));
        let read_budget = std::sync::Arc::new(super::Semaphore::new(2));
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let (panic_reply, panic_result) = tokio::sync::oneshot::channel();
        sender
            .send(super::CommandEnvelope {
                deadline,
                lifecycle: std::sync::Arc::new(super::CommandLifecycle::new()),
                class: super::CommandClass::Read,
                admission_ordinal: 0,
                global_permit: global_budget.clone().try_acquire_owned().test_ok()?,
                read_permit: Some(read_budget.clone().try_acquire_owned().test_ok()?),
                command: Command::PanicRead { reply: panic_reply },
            })
            .await
            .test_ok()?;
        let (pending_read_reply, _pending_read_result) = tokio::sync::oneshot::channel();
        sender
            .send(super::CommandEnvelope {
                deadline,
                lifecycle: std::sync::Arc::new(super::CommandLifecycle::new()),
                class: super::CommandClass::Read,
                admission_ordinal: 1,
                global_permit: global_budget.clone().try_acquire_owned().test_ok()?,
                read_permit: Some(read_budget.clone().try_acquire_owned().test_ok()?),
                command: Command::GetTimeline {
                    timeline: TimelineId::new(),
                    reply: pending_read_reply,
                },
            })
            .await
            .test_ok()?;
        let (pending_write_reply, _pending_write_result) = tokio::sync::oneshot::channel();
        sender
            .send(super::CommandEnvelope {
                deadline,
                lifecycle: std::sync::Arc::new(super::CommandLifecycle::new()),
                class: super::CommandClass::Write,
                admission_ordinal: 2,
                global_permit: global_budget.clone().try_acquire_owned().test_ok()?,
                read_permit: None,
                command: Command::Create {
                    owner: None,
                    name: "pending-unwind".to_owned(),
                    reply: pending_write_reply,
                },
            })
            .await
            .test_ok()?;
        drop(sender);

        let lifecycle = std::sync::Arc::new(std::sync::Mutex::new(super::LifecycleState::Open));
        let worker_lifecycle = std::sync::Arc::clone(&lifecycle);
        let worker = tokio::task::spawn_blocking(move || {
            super::worker_loop(
                &worker_lifecycle,
                std::sync::Arc::new(tokio::sync::Notify::new()),
                &mut receiver,
                super::ExecutorStore::Generic(Box::new(MemoryStore::new())),
                None,
                None,
            );
        });

        worker.await.test_ok()?;
        assert!(matches!(
            panic_result.await.test_ok()?,
            Err(super::StoreExecutorError::Unhealthy)
        ));
        assert!(matches!(
            *lifecycle.lock().test_ok()?,
            super::LifecycleState::Unhealthy { .. }
        ));
        assert_eq!(global_budget.available_permits(), 3);
        assert_eq!(read_budget.available_permits(), 2);

        Ok(())
    }

    #[tokio::test]
    async fn worker_unwind_releases_envelope_arriving_in_channel() {
        let result = worker_unwind_releases_envelope_arriving_in_channel_impl().await;
        assert!(
            result.is_ok(),
            "worker_unwind_releases_envelope_arriving_in_channel failed: {result:?}"
        );
    }

    async fn worker_unwind_releases_envelope_arriving_in_channel_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(2);
        let global_budget = std::sync::Arc::new(super::Semaphore::new(2));
        let read_budget = std::sync::Arc::new(super::Semaphore::new(1));
        let (observer, records) = super::SchedulerObserver::new(8);
        let (gate_sender, gate_receiver) = std::sync::mpsc::channel();
        observer.install_gate(gate_receiver);
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let (panic_reply, panic_result) = tokio::sync::oneshot::channel();
        sender
            .send(super::CommandEnvelope {
                deadline,
                lifecycle: std::sync::Arc::new(super::CommandLifecycle::new()),
                class: super::CommandClass::Read,
                admission_ordinal: 0,
                global_permit: global_budget.clone().try_acquire_owned().test_ok()?,
                read_permit: Some(read_budget.clone().try_acquire_owned().test_ok()?),
                command: Command::PanicRead { reply: panic_reply },
            })
            .await
            .test_ok()?;
        let lifecycle = std::sync::Arc::new(std::sync::Mutex::new(super::LifecycleState::Open));
        let worker_lifecycle = std::sync::Arc::clone(&lifecycle);
        let worker = tokio::task::spawn_blocking(move || {
            super::worker_loop(
                &worker_lifecycle,
                std::sync::Arc::new(tokio::sync::Notify::new()),
                &mut receiver,
                super::ExecutorStore::Generic(Box::new(MemoryStore::new())),
                None,
                Some(observer),
            );
        });
        assert!(matches!(
            records.recv().test_ok()?,
            super::SchedulerTrace::DrainCompleted {
                pending: 1,
                disconnected: false,
            }
        ));

        let (channel_reply, _channel_result) = tokio::sync::oneshot::channel();
        sender
            .send(super::CommandEnvelope {
                deadline,
                lifecycle: std::sync::Arc::new(super::CommandLifecycle::new()),
                class: super::CommandClass::Write,
                admission_ordinal: 1,
                global_permit: global_budget.clone().try_acquire_owned().test_ok()?,
                read_permit: None,
                command: Command::Create {
                    owner: None,
                    name: "channel-unwind".to_owned(),
                    reply: channel_reply,
                },
            })
            .await
            .test_ok()?;
        drop(sender);
        gate_sender.send(()).test_ok()?;
        worker.await.test_ok()?;
        assert!(matches!(
            panic_result.await.test_ok()?,
            Err(super::StoreExecutorError::Unhealthy)
        ));
        assert!(matches!(
            *lifecycle.lock().test_ok()?,
            super::LifecycleState::Unhealthy { .. }
        ));
        assert_eq!(global_budget.available_permits(), 2);
        assert_eq!(read_budget.available_permits(), 1);

        Ok(())
    }

    #[tokio::test]
    async fn read_admission_preserves_reserved_write_capacity_with_live_worker() {
        let result = read_admission_preserves_reserved_write_capacity_with_live_worker_impl().await;
        assert!(
            result.is_ok(),
            "read_admission_preserves_reserved_write_capacity_with_live_worker failed: {result:?}"
        );
    }

    async fn read_admission_preserves_reserved_write_capacity_with_live_worker_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let store = BlockingRootCountStore {
            inner: MemoryStore::new(),
            entered: entered_sender,
            release: release_receiver,
        };
        let executor = super::StoreExecutor::spawn_with_deadlines_for_test(
            super::ExecutorStore::Generic(Box::new(store)),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        );
        let count = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.root_count(1).await })
        };
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        let deadline = Instant::now() + std::time::Duration::from_secs(1);

        for _ in 0..(super::READ_CAPACITY - 1) {
            let (reply, _result) = tokio::sync::oneshot::channel();
            executor
                .try_submit(
                    Command::GetTimeline {
                        timeline: pos_core::TimelineId::new(),
                        reply,
                    },
                    deadline,
                    std::sync::Arc::new(super::CommandLifecycle::new()),
                )
                .test_ok()?;
        }

        let (reply, _result) = tokio::sync::oneshot::channel();
        assert!(matches!(
            executor.try_submit(
                Command::GetTimeline {
                    timeline: pos_core::TimelineId::new(),
                    reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            ),
            Err(super::StoreExecutorError::Saturated)
        ));

        let (reply, result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::Create {
                    owner: None,
                    name: "reserved-write".to_owned(),
                    reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;

        release_sender.send(()).test_ok()?;
        assert!(count.await.test_ok()?.is_ok());
        assert!(result.await.test_ok()?.is_ok());
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    fn submit_get_timeline(
        executor: &super::StoreExecutor,
        deadline: Instant,
    ) -> tokio::sync::oneshot::Receiver<Result<Option<Timeline>, super::StoreExecutorError>> {
        let (reply, result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::GetTimeline {
                    timeline: TimelineId::new(),
                    reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_value();
        result
    }

    fn release_scheduler_gate(
        records: &std::sync::mpsc::Receiver<super::SchedulerTrace>,
        gate_sender: &std::sync::mpsc::Sender<()>,
    ) -> Vec<u64> {
        release_scheduler_gate_at_pending(records, gate_sender, 9)
    }

    fn release_scheduler_gate_at_pending(
        records: &std::sync::mpsc::Receiver<super::SchedulerTrace>,
        gate_sender: &std::sync::mpsc::Sender<()>,
        expected_pending: usize,
    ) -> Vec<u64> {
        let mut selected = Vec::new();
        loop {
            match records.recv().test_value() {
                super::SchedulerTrace::DrainCompleted {
                    pending,
                    disconnected: _,
                } if pending == expected_pending => {
                    gate_sender.send(()).test_value();
                    return selected;
                }
                super::SchedulerTrace::Selected { ordinal, .. } => selected.push(ordinal),
                super::SchedulerTrace::Admitted { .. }
                | super::SchedulerTrace::DrainCompleted { .. } => {}
            }
        }
    }

    fn collect_selected(records: &std::sync::mpsc::Receiver<super::SchedulerTrace>) -> Vec<u64> {
        records
            .try_iter()
            .filter_map(|record| match record {
                super::SchedulerTrace::Selected { ordinal, .. } => Some(ordinal),
                super::SchedulerTrace::Admitted { .. }
                | super::SchedulerTrace::DrainCompleted { .. } => None,
            })
            .collect()
    }

    fn wait_for_selected(
        records: &std::sync::mpsc::Receiver<super::SchedulerTrace>,
        expected_ordinal: u64,
    ) {
        loop {
            match records.recv().test_value() {
                super::SchedulerTrace::Selected { ordinal, .. } if ordinal == expected_ordinal => {
                    return
                }
                super::SchedulerTrace::Admitted { .. }
                | super::SchedulerTrace::DrainCompleted { .. }
                | super::SchedulerTrace::Selected { .. } => {}
            }
        }
    }

    #[tokio::test]
    async fn reads_without_pending_writes_retain_fifo_after_the_burst() {
        let result = reads_without_pending_writes_retain_fifo_after_the_burst_impl().await;
        assert!(
            result.is_ok(),
            "reads_without_pending_writes_retain_fifo_after_the_burst failed: {result:?}"
        );
    }

    async fn reads_without_pending_writes_retain_fifo_after_the_burst_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let (observer, records) = super::SchedulerObserver::new(64);
        let executor = super::StoreExecutor::spawn_with_observer_for_test(
            super::ExecutorStore::Generic(Box::new(BlockingRootCountStore {
                inner: MemoryStore::new(),
                entered: entered_sender,
                release: release_receiver,
            })),
            observer,
        );
        let (root_reply, root_result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::RootCount {
                    host_roots: Vec::new(),
                    maximum: 1,
                    reply: root_reply,
                },
                Instant::now() + std::time::Duration::from_secs(1),
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let reads = (0..10)
            .map(|_| submit_get_timeline(&executor, deadline))
            .collect::<Vec<_>>();
        release_sender.send(()).test_ok()?;
        assert!(root_result.await.test_ok()?.is_ok());
        for result in reads {
            assert!(result.await.test_ok()?.is_ok());
        }
        let selected = records
            .try_iter()
            .filter_map(|record| match record {
                super::SchedulerTrace::Selected { ordinal, .. } => Some(ordinal),
                super::SchedulerTrace::Admitted { .. }
                | super::SchedulerTrace::DrainCompleted { .. } => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(selected, (0..=10).collect::<Vec<_>>());
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn queued_write_is_selected_immediately_without_pending_reads() {
        let result = queued_write_is_selected_immediately_without_pending_reads_impl().await;
        assert!(
            result.is_ok(),
            "queued_write_is_selected_immediately_without_pending_reads failed: {result:?}"
        );
    }

    async fn queued_write_is_selected_immediately_without_pending_reads_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let (observer, records) = super::SchedulerObserver::new(16);
        let executor = super::StoreExecutor::spawn_with_observer_for_test(
            super::ExecutorStore::Generic(Box::new(BlockingRootCountStore {
                inner: MemoryStore::new(),
                entered: entered_sender,
                release: release_receiver,
            })),
            observer,
        );
        let (root_reply, root_result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::RootCount {
                    host_roots: Vec::new(),
                    maximum: 1,
                    reply: root_reply,
                },
                Instant::now() + std::time::Duration::from_secs(1),
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        let (write_reply, write_result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::Create {
                    owner: None,
                    name: "immediate-write".to_owned(),
                    reply: write_reply,
                },
                Instant::now() + std::time::Duration::from_secs(1),
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        release_sender.send(()).test_ok()?;
        assert!(root_result.await.test_ok()?.is_ok());
        assert!(write_result.await.test_ok()?.is_ok());
        let selected = records
            .try_iter()
            .filter_map(|record| match record {
                super::SchedulerTrace::Selected {
                    ordinal,
                    class,
                    reads_since_write,
                } => Some((ordinal, class, reads_since_write)),
                super::SchedulerTrace::Admitted { .. }
                | super::SchedulerTrace::DrainCompleted { .. } => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            selected,
            vec![
                (0, super::CommandClass::Read, 0),
                (1, super::CommandClass::Write, 1)
            ]
        );
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn expired_burst_entries_do_not_change_fairness_priority() {
        let result = expired_burst_entries_do_not_change_fairness_priority_impl().await;
        assert!(
            result.is_ok(),
            "expired_burst_entries_do_not_change_fairness_priority failed: {result:?}"
        );
    }

    async fn expired_burst_entries_do_not_change_fairness_priority_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let (observer, records) = super::SchedulerObserver::new(64);
        let executor = super::StoreExecutor::spawn_with_observer_for_test(
            super::ExecutorStore::Generic(Box::new(BlockingRootCountStore {
                inner: MemoryStore::new(),
                entered: entered_sender,
                release: release_receiver,
            })),
            std::sync::Arc::clone(&observer),
        );
        let (root_reply, root_result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::RootCount {
                    host_roots: Vec::new(),
                    maximum: 1,
                    reply: root_reply,
                },
                Instant::now() + std::time::Duration::from_secs(1),
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let live_reads = (0..6)
            .map(|_| submit_get_timeline(&executor, deadline))
            .collect::<Vec<_>>();
        let expired_read = {
            let (reply, result) = tokio::sync::oneshot::channel();
            executor
                .try_submit(
                    Command::GetTimeline {
                        timeline: TimelineId::new(),
                        reply,
                    },
                    Instant::now()
                        .checked_sub(std::time::Duration::from_secs(1))
                        .test_ok()?,
                    std::sync::Arc::new(super::CommandLifecycle::new()),
                )
                .test_ok()?;
            result
        };
        let live_read = submit_get_timeline(&executor, deadline);
        let expired_write = {
            let (reply, result) = tokio::sync::oneshot::channel();
            executor
                .try_submit(
                    Command::Create {
                        owner: None,
                        name: "expired-priority".to_owned(),
                        reply,
                    },
                    Instant::now()
                        .checked_sub(std::time::Duration::from_secs(1))
                        .test_ok()?,
                    std::sync::Arc::new(super::CommandLifecycle::new()),
                )
                .test_ok()?;
            result
        };
        let (write_reply, write_result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::Create {
                    owner: None,
                    name: "live-priority".to_owned(),
                    reply: write_reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        let trailing_read = submit_get_timeline(&executor, deadline);
        let (gate_sender, gate_receiver) = std::sync::mpsc::channel();
        observer.install_gate(gate_receiver);
        release_sender.send(()).test_ok()?;
        let mut selected = release_scheduler_gate_at_pending(&records, &gate_sender, 11);
        assert!(root_result.await.test_ok()?.is_ok());
        for result in live_reads {
            assert!(result.await.test_ok()?.is_ok());
        }
        assert!(expired_read.await.test_ok()?.is_err());
        assert!(live_read.await.test_ok()?.is_ok());
        assert!(expired_write.await.test_ok()?.is_err());
        assert!(write_result.await.test_ok()?.is_ok());
        assert!(trailing_read.await.test_ok()?.is_ok());
        selected.extend(collect_selected(&records));
        assert_eq!(selected, vec![0, 1, 2, 3, 4, 5, 6, 8, 10, 11]);
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn pending_write_is_selected_after_eight_consecutive_reads() {
        let result = pending_write_is_selected_after_eight_consecutive_reads_impl().await;
        assert!(
            result.is_ok(),
            "pending_write_is_selected_after_eight_consecutive_reads failed: {result:?}"
        );
    }

    async fn pending_write_is_selected_after_eight_consecutive_reads_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let operations = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let created_names = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (observer, records) = super::SchedulerObserver::new(64);
        let executor = super::StoreExecutor::spawn_with_observer_for_test(
            super::ExecutorStore::Generic(Box::new(OrderedStore {
                inner: MemoryStore::new(),
                operations: std::sync::Arc::clone(&operations),
                created_names,
                entered: entered_sender,
                release: release_receiver,
            })),
            std::sync::Arc::clone(&observer),
        );

        let (root_reply, root_result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::RootCount {
                    host_roots: Vec::new(),
                    maximum: 1,
                    reply: root_reply,
                },
                Instant::now() + std::time::Duration::from_secs(1),
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let read_results = (0..8)
            .map(|_| submit_get_timeline(&executor, deadline))
            .collect::<Vec<_>>();

        let (create_reply, create_result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::Create {
                    owner: None,
                    name: "fair-write".to_owned(),
                    reply: create_reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;

        let (gate_sender, gate_receiver) = std::sync::mpsc::channel();
        observer.install_gate(gate_receiver);
        release_sender.send(()).test_ok()?;
        let mut selected = release_scheduler_gate(&records, &gate_sender);
        assert!(root_result.await.test_ok()?.is_ok());
        assert!(create_result.await.test_ok()?.is_ok());
        for result in read_results {
            assert!(result.await.test_ok()?.is_ok());
        }

        let operations = operations.lock().test_ok()?.clone();
        assert_eq!(
            &operations[..10],
            &[
                "root_count",
                "read",
                "read",
                "read",
                "read",
                "read",
                "read",
                "read",
                "create",
                "read",
            ]
        );
        selected.extend(collect_selected(&records));
        assert_eq!(&selected[..10], &[0, 1, 2, 3, 4, 5, 6, 7, 9, 8]);
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn write_admitted_after_eighth_read_probe_is_selected_at_next_boundary() {
        let result =
            write_admitted_after_eighth_read_probe_is_selected_at_next_boundary_impl().await;
        assert!(result.is_ok(), "write_admitted_after_eighth_read_probe_is_selected_at_next_boundary failed: {result:?}");
    }

    async fn write_admitted_after_eighth_read_probe_is_selected_at_next_boundary_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let operations = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let created_names = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let (observer, records) = super::SchedulerObserver::new(64);
        let executor = super::StoreExecutor::spawn_with_observer_for_test(
            super::ExecutorStore::Generic(Box::new(OrderedStore {
                inner: MemoryStore::new(),
                operations: std::sync::Arc::clone(&operations),
                created_names,
                entered: entered_sender,
                release: release_receiver,
            })),
            std::sync::Arc::clone(&observer),
        );

        let (root_reply, root_result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::RootCount {
                    host_roots: Vec::new(),
                    maximum: 1,
                    reply: root_reply,
                },
                Instant::now() + std::time::Duration::from_secs(1),
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let read_results = (0..8)
            .map(|_| submit_get_timeline(&executor, deadline))
            .collect::<Vec<_>>();
        let (first_gate_sender, first_gate_receiver) = std::sync::mpsc::channel();
        observer.install_gate(first_gate_receiver);
        release_sender.send(()).test_ok()?;
        drop(release_scheduler_gate_at_pending(
            &records,
            &first_gate_sender,
            8,
        ));
        assert!(root_result.await.test_ok()?.is_ok());
        for result in read_results {
            assert!(result.await.test_ok()?.is_ok());
        }
        wait_for_selected(&records, 8);

        let (second_gate_sender, second_gate_receiver) = std::sync::mpsc::channel();
        observer.install_gate(second_gate_receiver);
        let (write_reply, write_result) = tokio::sync::oneshot::channel();
        let write_ordinal = executor
            .try_submit_with_admission_for_test(
                Command::Create {
                    owner: None,
                    name: "post-probe-write".to_owned(),
                    reply: write_reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        let selected_before_write =
            release_scheduler_gate_at_pending(&records, &second_gate_sender, 1);
        assert!(write_result.await.test_ok()?.is_ok());

        let write_burst_counters = records
            .try_iter()
            .filter_map(|record| match record {
                super::SchedulerTrace::Selected {
                    ordinal,
                    class: super::CommandClass::Write,
                    reads_since_write,
                } if ordinal == write_ordinal => Some(reads_since_write),
                super::SchedulerTrace::Admitted { .. }
                | super::SchedulerTrace::DrainCompleted { .. }
                | super::SchedulerTrace::Selected { .. } => None,
            })
            .collect::<Vec<_>>();
        assert!(!selected_before_write.contains(&write_ordinal));
        assert_eq!(write_burst_counters, vec![8]);
        let expected = [["root_count"].as_slice(), &["read"; 8], &["create"]].concat();
        assert_eq!(&operations.lock().test_ok()?[..10], expected.as_slice());
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn interleaved_writes_retain_successful_admission_order() {
        let result = interleaved_writes_retain_successful_admission_order_impl().await;
        assert!(
            result.is_ok(),
            "interleaved_writes_retain_successful_admission_order failed: {result:?}"
        );
    }

    async fn interleaved_writes_retain_successful_admission_order_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let operations = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let created_names = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let executor = super::StoreExecutor::spawn_with_deadlines_for_test(
            super::ExecutorStore::Generic(Box::new(OrderedStore {
                inner: MemoryStore::new(),
                operations,
                created_names: std::sync::Arc::clone(&created_names),
                entered: entered_sender,
                release: release_receiver,
            })),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        );

        let (root_reply, root_result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::RootCount {
                    host_roots: Vec::new(),
                    maximum: 1,
                    reply: root_reply,
                },
                Instant::now() + std::time::Duration::from_secs(1),
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;

        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        let (first_reply, first_result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::Create {
                    owner: None,
                    name: "write-1".to_owned(),
                    reply: first_reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        let read_result = submit_get_timeline(&executor, deadline);
        let (second_reply, second_result) = tokio::sync::oneshot::channel();
        executor
            .try_submit(
                Command::Create {
                    owner: None,
                    name: "write-2".to_owned(),
                    reply: second_reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;

        release_sender.send(()).test_ok()?;
        assert!(root_result.await.test_ok()?.is_ok());
        assert!(first_result.await.test_ok()?.is_ok());
        assert!(read_result.await.test_ok()?.is_ok());
        assert!(second_result.await.test_ok()?.is_ok());
        assert_eq!(
            *created_names.lock().test_ok()?,
            vec!["write-1".to_owned(), "write-2".to_owned()]
        );
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    fn spawn_append_producer(
        executor: std::sync::Arc<super::StoreExecutor>,
        barrier: std::sync::Arc<std::sync::Barrier>,
        timeline: TimelineId,
    ) -> std::thread::JoinHandle<(u64, u64)> {
        std::thread::spawn(move || {
            barrier.wait();
            let (reply, result) = tokio::sync::oneshot::channel();
            let draft = EventDraft::new(
                EntityId::new(),
                Kind::new("concurrent.append"),
                CanonicalBytes::from_static(b"append"),
            );
            let ordinal = executor
                .try_submit_with_admission_for_test(
                    Command::Append {
                        timeline,
                        drafts: vec![draft],
                        maximum: None,
                        reply,
                    },
                    Instant::now() + std::time::Duration::from_secs(1),
                    std::sync::Arc::new(super::CommandLifecycle::new()),
                )
                .test_value();
            let events = result.blocking_recv().test_value().test_value();
            (ordinal, events.into_iter().next().test_value().seq.as_u64())
        })
    }

    fn spawn_identified_producer(
        executor: std::sync::Arc<super::StoreExecutor>,
        barrier: std::sync::Arc<std::sync::Barrier>,
        timeline: TimelineId,
    ) -> std::thread::JoinHandle<(u64, u64)> {
        std::thread::spawn(move || {
            barrier.wait();
            let (reply, result) = tokio::sync::oneshot::channel();
            let draft = EventDraft::new(
                EntityId::new(),
                Kind::new("concurrent.identified"),
                CanonicalBytes::from_static(b"identified"),
            );
            let ordinal = executor
                .try_submit_with_admission_for_test(
                    Command::AppendIdentified {
                        timeline,
                        identity: AppendIdentity::new(
                            AppendDedupKey::from_keyed_hash([7; 32]),
                            AppendDedupScope::from_keyed_hash([8; 32]),
                        ),
                        intent: AppendIntent::new(&draft),
                        maximum: 100,
                        reply,
                    },
                    Instant::now() + std::time::Duration::from_secs(1),
                    std::sync::Arc::new(super::CommandLifecycle::new()),
                )
                .test_value();
            let outcome = result
                .blocking_recv()
                .test_value()
                .test_value()
                .test_value();
            let pos_core::store::AppendOrDuplicateOutcome::Appended(event) = outcome else {
                std::panic::resume_unwind(Box::new("identified producer must append a new event"));
            };
            (ordinal, event.seq.as_u64())
        })
    }

    #[tokio::test]
    async fn coordinated_same_timeline_appends_follow_admission_order() {
        let result = coordinated_same_timeline_appends_follow_admission_order_impl().await;
        assert!(
            result.is_ok(),
            "coordinated_same_timeline_appends_follow_admission_order failed: {result:?}"
        );
    }

    async fn coordinated_same_timeline_appends_follow_admission_order_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (entered_sender, entered_receiver) = std::sync::mpsc::channel();
        let (release_sender, release_receiver) = std::sync::mpsc::channel();
        let (observer, records) = super::SchedulerObserver::new(64);
        let executor = std::sync::Arc::new(super::StoreExecutor::spawn_with_observer_for_test(
            super::ExecutorStore::Generic(Box::new(BlockingRootCountStore {
                inner: MemoryStore::new(),
                entered: entered_sender,
                release: release_receiver,
            })),
            observer,
        ));
        let timeline = executor
            .create("concurrent-appends".to_owned(), None)
            .await
            .test_ok()?;
        let timeline_id = timeline.id();
        let blocker = {
            let executor = executor.clone();
            tokio::spawn(async move { executor.root_count(1).await })
        };
        tokio::task::spawn_blocking(move || {
            assert!(entered(&entered_receiver));
        })
        .await
        .test_ok()?;
        drop(records.try_iter().collect::<Vec<_>>());

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let append_thread = spawn_append_producer(
            std::sync::Arc::clone(&executor),
            std::sync::Arc::clone(&barrier),
            timeline_id,
        );
        let identified_thread = spawn_identified_producer(
            std::sync::Arc::clone(&executor),
            std::sync::Arc::clone(&barrier),
            timeline_id,
        );

        barrier.wait();
        release_sender.send(()).test_ok()?;
        assert!(blocker.await.test_ok()?.is_ok());
        let mut admitted = [
            append_thread.join().test_ok()?,
            identified_thread.join().test_ok()?,
        ];
        admitted.sort_unstable();
        assert_eq!(
            admitted.iter().map(|(_, seq)| *seq).collect::<Vec<_>>(),
            vec![1, 2]
        );
        let selected = records
            .try_iter()
            .filter_map(|record| match record {
                super::SchedulerTrace::Selected {
                    ordinal,
                    class: super::CommandClass::Write,
                    ..
                } => Some(ordinal),
                super::SchedulerTrace::Admitted { .. }
                | super::SchedulerTrace::DrainCompleted { .. }
                | super::SchedulerTrace::Selected { .. } => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            selected,
            admitted
                .iter()
                .map(|(ordinal, _)| *ordinal)
                .collect::<Vec<_>>()
        );
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn failed_send_releases_admission_permits() {
        let result = failed_send_releases_admission_permits_impl().await;
        assert!(
            result.is_ok(),
            "failed_send_releases_admission_permits failed: {result:?}"
        );
    }

    async fn failed_send_releases_admission_permits_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        let deadline = Instant::now() + std::time::Duration::from_secs(1);

        let (first_reply, _first_result) = tokio::sync::oneshot::channel();
        let first_ordinal = executor
            .try_submit_with_admission_for_test(
                Command::GetTimeline {
                    timeline: TimelineId::new(),
                    reply: first_reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        assert_eq!(first_ordinal, 0);
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY - 1
        );
        assert_eq!(
            executor.control.read_budget.available_permits(),
            super::READ_CAPACITY - 1
        );

        let (second_reply, _second_result) = tokio::sync::oneshot::channel();
        assert!(matches!(
            executor.try_submit(
                Command::GetTimeline {
                    timeline: TimelineId::new(),
                    reply: second_reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            ),
            Err(super::StoreExecutorError::Saturated)
        ));
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY - 1
        );
        assert_eq!(
            executor.control.read_budget.available_permits(),
            super::READ_CAPACITY - 1
        );

        drop(receiver.recv().await.test_ok()?);
        let (third_reply, _third_result) = tokio::sync::oneshot::channel();
        let third_ordinal = executor
            .try_submit_with_admission_for_test(
                Command::GetTimeline {
                    timeline: TimelineId::new(),
                    reply: third_reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        assert_eq!(third_ordinal, 1);
        drop(receiver.recv().await.test_ok()?);
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY
        );
        assert_eq!(
            executor.control.read_budget.available_permits(),
            super::READ_CAPACITY
        );

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn failed_read_acquisition_releases_global_permit() {
        let result = failed_read_acquisition_releases_global_permit_impl();
        assert!(
            result.is_ok(),
            "failed_read_acquisition_releases_global_permit failed: {result:?}"
        );
    }

    fn failed_read_acquisition_releases_global_permit_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(super::QUEUE_CAPACITY);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        let deadline = Instant::now() + std::time::Duration::from_secs(1);

        for _ in 0..super::READ_CAPACITY {
            let (reply, _result) = tokio::sync::oneshot::channel();
            executor
                .try_submit(
                    Command::GetTimeline {
                        timeline: TimelineId::new(),
                        reply,
                    },
                    deadline,
                    std::sync::Arc::new(super::CommandLifecycle::new()),
                )
                .test_ok()?;
        }
        assert_eq!(executor.control.global_budget.available_permits(), 8);
        assert_eq!(executor.control.read_budget.available_permits(), 0);

        let (reply, _result) = tokio::sync::oneshot::channel();
        assert!(matches!(
            executor.try_submit(
                Command::GetTimeline {
                    timeline: TimelineId::new(),
                    reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            ),
            Err(super::StoreExecutorError::Saturated)
        ));
        assert_eq!(executor.control.global_budget.available_permits(), 8);
        assert_eq!(executor.control.read_budget.available_permits(), 0);

        while let Ok(envelope) = receiver.try_recv() {
            drop(envelope);
        }
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY
        );
        assert_eq!(
            executor.control.read_budget.available_permits(),
            super::READ_CAPACITY
        );

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn global_admission_exhaustion_releases_without_consuming_ordinal() {
        let result = global_admission_exhaustion_releases_without_consuming_ordinal_impl().await;
        assert!(
            result.is_ok(),
            "global_admission_exhaustion_releases_without_consuming_ordinal failed: {result:?}"
        );
    }

    async fn global_admission_exhaustion_releases_without_consuming_ordinal_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(super::QUEUE_CAPACITY);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        for expected in 0..super::QUEUE_CAPACITY {
            let (reply, _result) = tokio::sync::oneshot::channel();
            let ordinal = executor
                .try_submit_with_admission_for_test(
                    Command::Create {
                        owner: None,
                        name: format!("global-{expected}"),
                        reply,
                    },
                    deadline,
                    std::sync::Arc::new(super::CommandLifecycle::new()),
                )
                .test_ok()?;
            assert_eq!(ordinal, u64::try_from(expected).test_ok()?);
        }
        let (reply, _result) = tokio::sync::oneshot::channel();
        assert!(matches!(
            executor.try_submit_with_admission_for_test(
                Command::Create {
                    owner: None,
                    name: "global-saturated".to_owned(),
                    reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            ),
            Err(super::StoreExecutorError::Saturated)
        ));
        assert_eq!(executor.control.global_budget.available_permits(), 0);
        while let Ok(envelope) = receiver.try_recv() {
            drop(envelope);
        }
        let (reply, _result) = tokio::sync::oneshot::channel();
        let ordinal = executor
            .try_submit_with_admission_for_test(
                Command::Create {
                    owner: None,
                    name: "after-global-saturation".to_owned(),
                    reply,
                },
                deadline,
                std::sync::Arc::new(super::CommandLifecycle::new()),
            )
            .test_ok()?;
        assert_eq!(ordinal, super::QUEUE_CAPACITY as u64);
        drop(receiver.recv().await.test_ok()?);
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY
        );

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn closed_send_releases_admission_permits() {
        let result = closed_send_releases_admission_permits_impl();
        assert!(
            result.is_ok(),
            "closed_send_releases_admission_permits failed: {result:?}"
        );
    }

    fn closed_send_releases_admission_permits_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        drop(receiver);
        let executor = super::StoreExecutor::from_sender_for_test(sender);
        let (reply, _result) = tokio::sync::oneshot::channel();

        assert!(matches!(
            executor.try_submit_with_admission_for_test(
                Command::Create {
                    owner: None,
                    name: "closed".to_owned(),
                    reply,
                },
                Instant::now() + std::time::Duration::from_secs(1),
                std::sync::Arc::new(super::CommandLifecycle::new()),
            ),
            Err(super::StoreExecutorError::Closed)
        ));
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY
        );
        assert_eq!(
            executor.control.read_budget.available_permits(),
            super::READ_CAPACITY
        );
        assert_eq!(
            *executor.control.next_admission_ordinal.lock().test_ok()?,
            0
        );

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn normal_completion_releases_admission_permits() {
        let result = normal_completion_releases_admission_permits_impl().await;
        assert!(
            result.is_ok(),
            "normal_completion_releases_admission_permits failed: {result:?}"
        );
    }

    async fn normal_completion_releases_admission_permits_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let executor = super::StoreExecutor::new(Box::new(MemoryStore::new()));
        assert!(executor.create("completed".to_owned(), None).await.is_ok());
        assert!(executor.timeline(TimelineId::new()).await.is_ok());
        tokio::time::timeout(Duration::from_secs(1), async {
            while executor.control.global_budget.available_permits() != super::QUEUE_CAPACITY
                || executor.control.read_budget.available_permits() != super::READ_CAPACITY
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .test_ok()?;
        assert_eq!(
            executor.control.global_budget.available_permits(),
            super::QUEUE_CAPACITY
        );
        assert_eq!(
            executor.control.read_budget.available_permits(),
            super::READ_CAPACITY
        );
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    #[tokio::test]
    async fn pending_append_identity_cleanup_forwards_durable_marker(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut store = MemoryStore::new();
        store.bind_erasure_gate(Arc::new(pos_core::ErasureContainmentGateV1::new_test_open()))?;
        let timeline = store.create_timeline("pending-cleanup").test_ok()?.id();
        let scope = AppendDedupScope::from_keyed_hash([201; 32]);
        for key in [202, 203] {
            store
                .append_or_duplicate(
                    timeline,
                    AppendIdentity::new(AppendDedupKey::from_keyed_hash([key; 32]), scope),
                    WallTime::from_micros(1),
                    EventDraft::new(
                        EntityId::new(),
                        Kind::new("world.action.v1"),
                        CanonicalBytes::from_vec(vec![key]),
                    ),
                )
                .test_ok()?;
        }
        let outcome = store
            .remove_append_identities_bounded(scope, NonZeroUsize::MIN)
            .test_ok()?;
        assert!(outcome.more_may_remain);

        let executor = super::StoreExecutor::new(Box::new(store));
        assert_eq!(
            executor.pending_append_identity_cleanup().await.test_ok()?,
            Some(scope)
        );
        executor.shutdown().await.test_ok()?;
        drop(executor);
        Ok(())
    }

    #[test]
    fn owntracks_ingress_fails_closed_for_a_generic_store(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut state = ExecutorState {
            store: ExecutorStore::Generic(Box::new(MemoryStore::new())),
            owntracks_owner_key: None,
            owntracks_rate_limiter: OwnTracksRateLimiter {
                buckets: HashMap::new(),
            },
        };
        let error = prepare_owntracks_ingress(
            &mut state,
            [1; 32],
            [2; 32],
            CanonicalBytes::from_static(b"payload"),
        )
        .test_err()?;
        assert!(matches!(error, CoreError::GeographicAdmissionUnavailable));

        state.owntracks_owner_key = Some([3; 32]);
        let error = prepare_owntracks_ingress(
            &mut state,
            [1; 32],
            [2; 32],
            CanonicalBytes::from_static(b"payload"),
        )
        .test_err()?;
        assert!(matches!(error, CoreError::GeographicAdmissionUnavailable));

        Ok(())
    }

    #[test]
    fn owntracks_ingress_requires_an_owner_key(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut state = ExecutorState {
            store: ExecutorStore::Gateway(GatewayExecutorStore::OwnTracks(Box::new(
                MemoryStore::new(),
            ))),
            owntracks_owner_key: None,
            owntracks_rate_limiter: OwnTracksRateLimiter {
                buckets: HashMap::new(),
            },
        };
        let error = prepare_owntracks_ingress(
            &mut state,
            [1; 32],
            [2; 32],
            CanonicalBytes::from_static(b"payload"),
        )
        .test_err()?;
        assert!(matches!(error, CoreError::GeographicAdmissionUnavailable));

        Ok(())
    }

    #[tokio::test]
    async fn owntracks_executor_dispatches_geo_admission_commands() {
        let result = owntracks_executor_dispatches_geo_admission_commands_impl().await;
        assert!(
            result.is_ok(),
            "owntracks_executor_dispatches_geo_admission_commands failed: {result:?}"
        );
    }

    #[test]
    fn a_host_failure_is_never_a_location_refusal() {
        for failure in [
            ErasureHostErrorV1::AuthorizationDenied,
            ErasureHostErrorV1::AdapterFailure,
        ] {
            assert!(matches!(
                super::location_result::<(), _>(Err(failure), super::host_error_to_core),
                Err(CoreError::Storage(_))
            ));
        }
        assert!(matches!(
            super::location_result::<(), _>(
                Err(ErasureHostErrorV1::AccessFrozen),
                super::host_error_to_core
            ),
            Err(CoreError::ErasureAccessFrozen)
        ));
        assert!(matches!(
            super::location_result(
                Ok::<_, ErasureHostErrorV1>(Ok(())),
                super::host_error_to_core
            ),
            Ok(())
        ));
    }

    #[test]
    fn an_expired_location_head_answers_the_deadline() {
        let (reply, result) = tokio::sync::oneshot::channel();
        Box::new(super::LocationHeadCommand {
            timeline: TimelineId::new(),
            subject: EntityId::new(),
            reply,
        })
        .expire_unrun();
        assert!(matches!(
            result.blocking_recv(),
            Ok(Err(super::StoreExecutorError::DeadlineExceeded))
        ));
    }

    async fn owntracks_executor_dispatches_geo_admission_commands_impl(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let host = ErasureExecutionHostV1::open_gateway_verified_empty(
            pos_store::StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )?;
        let executor = super::StoreExecutor::new_with_owntracks_erasure_host(
            host,
            [0; 32],
            crate::serving_permit(&ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared)),
        )?;
        let preparation = executor
            .prepare_owntracks_ingress([1; 32], [2; 32], CanonicalBytes::from_static(b"payload"))
            .await;
        assert!(matches!(
            preparation,
            Err(super::StoreExecutorError::Store(
                CoreError::GeographicAdmissionAuthenticationFailed
            ))
        ));
        let head = executor.protected_logical_head(TimelineId::new()).await;
        assert!(matches!(
            head,
            Err(super::StoreExecutorError::Store(CoreError::Storage(_)))
        ));
        let writer = executor
            .location_writer_head(TimelineId::new(), EntityId::new())
            .await;
        assert!(matches!(
            writer,
            Err(super::StoreExecutorError::Store(
                CoreError::GeographicAdmissionValidationFailed
            ))
        ));
        let request = GeoLocationAdmissionRequestV1::from_input(GeoLocationAdmissionInputV1::new(
            TimelineId::new(),
            EntityId::new(),
            CanonicalBytes::from_static(b"payload"),
            0,
            ([0; 32], 0, [0; 32]),
            (0, false, 0),
            ([0; 32], [0; 32]),
        ));
        let admission = executor.admit_geo_location(request).await;
        assert!(matches!(
            admission,
            Err(super::StoreExecutorError::Store(
                CoreError::ErasureContainmentUnavailable
            ))
        ));
        executor.shutdown().await.test_ok()?;

        drop(executor);

        Ok(())
    }

    #[test]
    fn owntracks_rate_state_expires_without_reaching_the_cardinality_limit(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let key = OwnTracksIngressRateKeyV1::from_owner_keyed_bytes([1; 32]);
        let mut limiter = OwnTracksRateLimiter {
            buckets: HashMap::from([(
                key,
                super::OwnTracksTokenBucket {
                    tokens: 0,
                    last_refill: Instant::now()
                        .checked_sub(super::OWNTRACKS_RATE_STATE_TTL)
                        .test_ok()?,
                },
            )]),
        };
        assert!(limiter.allow(OwnTracksIngressRateKeyV1::from_owner_keyed_bytes([2; 32],)));
        assert_eq!(limiter.buckets.len(), 1);
        assert!(!limiter.buckets.contains_key(&key));

        Ok(())
    }

    #[test]
    fn owntracks_rate_state_evicts_the_oldest_key_at_capacity(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let now = Instant::now();
        let oldest = OwnTracksIngressRateKeyV1::from_owner_keyed_bytes([1; 32]);
        let newest = OwnTracksIngressRateKeyV1::from_owner_keyed_bytes([2; 32]);
        let replacement = OwnTracksIngressRateKeyV1::from_owner_keyed_bytes([255; 32]);
        let mut buckets = HashMap::new();
        for byte in 0..super::OWNTRACKS_RATE_KEYS_MAXIMUM {
            buckets.insert(
                OwnTracksIngressRateKeyV1::from_owner_keyed_bytes(
                    [u8::try_from(byte).test_ok()?; 32],
                ),
                super::OwnTracksTokenBucket {
                    tokens: 1,
                    last_refill: now,
                },
            );
        }
        buckets.insert(
            oldest,
            super::OwnTracksTokenBucket {
                tokens: 1,
                last_refill: now
                    .checked_sub(std::time::Duration::from_secs(1))
                    .test_ok()?,
            },
        );
        buckets.insert(
            newest,
            super::OwnTracksTokenBucket {
                tokens: 1,
                last_refill: now,
            },
        );
        let mut limiter = OwnTracksRateLimiter { buckets };

        assert!(limiter.allow(replacement));
        assert_eq!(limiter.buckets.len(), super::OWNTRACKS_RATE_KEYS_MAXIMUM);
        assert!(!limiter.buckets.contains_key(&oldest));
        assert!(limiter.buckets.contains_key(&replacement));
        assert!(limiter.buckets.contains_key(&newest));

        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod fork_admission_submission_tests {
    use super::*;
    use ciborium::value::Value;
    use pos_crypto::fork_authentication::{
        verify_authenticated_principal_evidence_v1, ForkAuthenticationAdapterSigningKeyV1,
        ForkHostSigningKeyV1,
    };

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    struct ForkCommandsV1 {
        tuple: ForkDeliveryTupleV1,
        claim: ForkDeliveryClaimV1,
        command: ForkAdmissionHostCommandV1,
        proof: ForkAdmissionRecoveryProofV1,
    }

    fn cbor(value: &Value) -> TestResult<Vec<u8>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(value, &mut bytes)?;
        Ok(bytes)
    }

    /// Well-formed, signed FCC1 and FRP1 values; no executor below has a
    /// store that could accept them.
    fn fork_commands() -> TestResult<ForkCommandsV1> {
        let host = ForkHostSigningKeyV1::from_seed([81; 32])?;
        let adapter = ForkAuthenticationAdapterSigningKeyV1::from_seed([82; 32])?;
        let policy = ForkAuthenticationPolicyV1::new(vec![
            pos_core::fork_authentication::ForkAuthenticationAdapterPolicyV1 {
                adapter_id: "executor-adapter".to_owned(),
                verifying_key: adapter.public_key(),
                minimum_assurance: 1,
                registry_bindings: vec![Hash::from_bytes([83; 32])],
            },
        ])?;
        let evidence = adapter.sign_authenticated_principal(
            pos_core::fork_authentication::AuthenticatedPrincipalRecordV1 {
                principal: pos_core::PrincipalRefV1::try_new([84; 16], "executor.local")?,
                adapter_id: "executor-adapter".to_owned(),
                assurance: 1,
                issued_at: 0,
                expires_at: u64::MAX,
                registry_binding: Hash::from_bytes([83; 32]),
                operation_nonce: [85; 32],
            },
        )?;
        let verified = verify_authenticated_principal_evidence_v1(&policy, evidence)?;
        let principal = pos_core::fork_authentication::principal_digest_v1(
            &verified.evidence().record().principal,
        )?;
        let inner = cbor(&Value::Array(vec![
            Value::Text("FCC1".to_owned()),
            Value::Integer(1.into()),
            Value::Bytes(vec![86; 32]),
            Value::Bytes(vec![87; 32]),
            Value::Bytes(vec![88; 32]),
            Value::Bytes(verified.evidence().digest()?.as_bytes().to_vec()),
            Value::Bytes(principal.as_bytes().to_vec()),
            Value::Bytes(TimelineId::new().inner().to_bytes().to_vec()),
            Value::Integer(0.into()),
            Value::Integer(0.into()),
            Value::Bytes(vec![89; 32]),
            Value::Bytes(vec![90; 32]),
            Value::Integer(0.into()),
            Value::Text("executor-child".to_owned()),
        ]))?;
        let signature = host.sign_command(&inner, &verified)?;
        let command =
            ForkAdmissionHostCommandV1::from_canonical_cbor(&cbor(&Value::Array(vec![
                Value::Text("FAC1".to_owned()),
                Value::Integer(1.into()),
                Value::Bytes(inner),
                Value::Bytes(verified.evidence().to_canonical_cbor()?),
                Value::Bytes(signature.as_bytes().to_vec()),
            ]))?)?;
        let recovery = cbor(&Value::Array(vec![
            Value::Text("FRC1".to_owned()),
            Value::Integer(1.into()),
            Value::Bytes(vec![86; 32]),
            Value::Bytes(vec![87; 32]),
            Value::Integer(2.into()),
            Value::Bytes(vec![88; 32]),
        ]))?;
        let proof =
            ForkAdmissionRecoveryProofV1::from_canonical_cbor(&cbor(&Value::Array(vec![
                Value::Text("FRP1".to_owned()),
                Value::Integer(1.into()),
                Value::Bytes(recovery.clone()),
                Value::Bytes(host.sign_recovery(&recovery)?.as_bytes().to_vec()),
            ]))?)?;
        let tuple = ForkDeliveryTupleV1::new(
            Hash::from_bytes([91; 32]),
            pos_core::ForkAdmissionOperationKindV1::Fork,
            Hash::from_bytes([88; 32]),
        )?;
        Ok(ForkCommandsV1 {
            tuple,
            claim: ForkDeliveryClaimV1 {
                tuple,
                owner_fence: 1,
            },
            command,
            proof,
        })
    }

    /// Every command kind, submitted on a plain OS thread; returns the
    /// submission error of each, or `None` for a store result.
    fn submit_every_command(
        submitter: ForkAdmissionSubmitterV1,
    ) -> TestResult<Vec<Option<ForkAdmissionSubmissionErrorV1>>> {
        let commands = fork_commands()?;
        std::thread::spawn(move || {
            vec![
                submitter.claim_fork_delivery(commands.tuple).err(),
                submitter.cancel_pending_fork_delivery(commands.claim).err(),
                submitter
                    .execute_claimed_fork_delivery(commands.claim, &commands.command)
                    .err(),
                submitter
                    .recover_fork_delivery(
                        commands.tuple,
                        &commands.proof,
                        Hash::from_bytes([92; 32]),
                    )
                    .err(),
                submitter
                    .mark_fork_delivery(commands.claim, ForkDeliveryMarkV1::Delivered)
                    .err(),
                submitter
                    .mark_fork_delivery(commands.claim, ForkDeliveryMarkV1::Uncertain)
                    .err(),
                submitter
                    .register_fork_classifier(TimelineId::new(), Hash::from_bytes([93; 32]))
                    .err(),
            ]
        })
        .join()
        .map_err(|_| "Fork-admission submission thread panicked".into())
    }

    /// An attempt whose shared command was already taken by an earlier
    /// attempt neither runs nor replies again.
    #[test]
    fn a_taken_admission_attempt_is_inert() -> TestResult {
        let (reply, result) = std::sync::mpsc::sync_channel(1);
        let command = Arc::new(Mutex::new(Some(ForkAdmissionCommandV1::Claim {
            tuple: fork_commands()?.tuple,
            reply,
        })));
        Box::new(ForkAdmissionAttemptV1(Arc::clone(&command))).expire_unrun();
        assert_eq!(
            result.try_recv()?,
            Err(ForkAdmissionSubmissionErrorV1::Busy)
        );
        Box::new(ForkAdmissionAttemptV1(Arc::clone(&command))).expire_unrun();
        let mut state = ExecutorState {
            store: ExecutorStore::Generic(Box::new(pos_store::memory::MemoryStore::new())),
            owntracks_owner_key: None,
            owntracks_rate_limiter: OwnTracksRateLimiter {
                buckets: HashMap::new(),
            },
        };
        Box::new(ForkAdmissionAttemptV1(command)).run_on_worker(&mut state);
        assert!(result.try_recv().is_err());
        Ok(())
    }

    /// A classifier registration that expires while queued replies Busy.
    #[test]
    fn an_expired_classifier_registration_is_busy() -> TestResult {
        let (reply, result) = std::sync::mpsc::sync_channel(1);
        let command = Arc::new(Mutex::new(Some(ForkClassifierRegistrationCommandV1 {
            child: TimelineId::new(),
            admission_digest: Hash::from_bytes([94; 32]),
            reply,
        })));
        Box::new(ForkAdmissionAttemptV1(command)).expire_unrun();
        assert_eq!(
            result.try_recv()?,
            Err(ForkAdmissionSubmissionErrorV1::Busy)
        );
        Ok(())
    }

    #[tokio::test]
    async fn executors_without_a_fork_admission_slot_refuse_every_command() -> TestResult {
        let host = ErasureExecutionHostV1::open_verified_empty(
            pos_store::StoreConfig::Memory,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )?;
        let hosted = StoreExecutor::new_with_erasure_host(
            host,
            crate::serving_permit(&pos_core::ConsentAuthority::new(
                pos_core::ConsentAuthorityOriginV1::Unshared,
            )),
        )?;
        let generic = StoreExecutor::new(Box::new(pos_store::memory::MemoryStore::new()));
        for executor in [hosted, generic] {
            let refused = submit_every_command(ForkAdmissionSubmitterV1 {
                executor: executor.clone(),
            })?;
            assert_eq!(
                refused,
                vec![Some(ForkAdmissionSubmissionErrorV1::Unavailable); 7]
            );
            executor
                .shutdown()
                .await
                .map_err(|error| format!("executor shutdown failed: {error:?}"))?;
            assert_eq!(
                submit_every_command(ForkAdmissionSubmitterV1 { executor })?,
                vec![Some(ForkAdmissionSubmissionErrorV1::Unavailable); 7]
            );
        }
        Ok(())
    }

    fn short_deadline_submitter(
        capacity: usize,
    ) -> (ForkAdmissionSubmitterV1, mpsc::Receiver<CommandEnvelope>) {
        let (tx, rx) = mpsc::channel(capacity);
        (
            ForkAdmissionSubmitterV1 {
                executor: StoreExecutor::from_sender_with_deadlines_for_test(
                    tx,
                    Duration::from_millis(100),
                    Duration::from_secs(1),
                ),
            },
            rx,
        )
    }

    fn claim_on_thread(
        submitter: &ForkAdmissionSubmitterV1,
    ) -> TestResult<std::thread::JoinHandle<Option<ForkAdmissionSubmissionErrorV1>>> {
        let tuple = fork_commands()?.tuple;
        let submitter = submitter.clone();
        Ok(std::thread::spawn(move || {
            submitter.claim_fork_delivery(tuple).err()
        }))
    }

    fn joined(
        handle: std::thread::JoinHandle<Option<ForkAdmissionSubmissionErrorV1>>,
    ) -> TestResult<Option<ForkAdmissionSubmissionErrorV1>> {
        handle
            .join()
            .map_err(|_| "Fork-admission submission thread panicked".into())
    }

    /// ADR-109 r9 Decision 1 item 5: a command still queued at its deadline
    /// expires unexecuted, and a saturated queue is retried only until the
    /// same deadline; both are `Busy` (code 6).
    #[tokio::test]
    async fn queued_expiry_and_bounded_saturation_are_busy() -> TestResult {
        let (submitter, rx) = short_deadline_submitter(1);
        assert_eq!(
            joined(claim_on_thread(&submitter)?)?,
            Some(ForkAdmissionSubmissionErrorV1::Busy)
        );
        assert_eq!(
            joined(claim_on_thread(&submitter)?)?,
            Some(ForkAdmissionSubmissionErrorV1::Busy)
        );
        drop(rx);
        Ok(())
    }

    /// A reply dropped before the command started is `Unavailable`; after the
    /// start its outcome is unknown (`Lost`), and a started command is
    /// awaited past its deadline.
    #[tokio::test]
    async fn dropped_and_late_replies_follow_the_command_lifecycle() -> TestResult {
        let (submitter, mut rx) = short_deadline_submitter(4);
        let queued = claim_on_thread(&submitter)?;
        drop(rx.recv().await.ok_or("queued claim was not admitted")?);
        assert_eq!(
            joined(queued)?,
            Some(ForkAdmissionSubmissionErrorV1::Unavailable)
        );

        let started = claim_on_thread(&submitter)?;
        let envelope = rx.recv().await.ok_or("started claim was not admitted")?;
        assert_eq!(envelope.lifecycle.start(), StartOutcome::Started);
        drop(envelope);
        assert_eq!(joined(started)?, Some(ForkAdmissionSubmissionErrorV1::Lost));

        let late = claim_on_thread(&submitter)?;
        {
            let envelope = rx.recv().await.ok_or("late claim was not admitted")?;
            assert_eq!(envelope.lifecycle.start(), StartOutcome::Started);
            tokio::time::sleep(Duration::from_millis(200)).await;
            expire_envelope(envelope);
        }
        assert_eq!(joined(late)?, Some(ForkAdmissionSubmissionErrorV1::Busy));

        let abandoned = claim_on_thread(&submitter)?;
        let envelope = rx.recv().await.ok_or("abandoned claim was not admitted")?;
        assert_eq!(envelope.lifecycle.start(), StartOutcome::Started);
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(envelope);
        assert_eq!(
            joined(abandoned)?,
            Some(ForkAdmissionSubmissionErrorV1::Lost)
        );
        Ok(())
    }
}
