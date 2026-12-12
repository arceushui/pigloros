//! The bounded provider execute path (ADR-069 sections 4, 6 and 7, #441).
//!
//! [`execute`] composes one reserved, admitted attempt from its rechecked
//! root to its end:
//!
//! 1. the admitted execution mode must be the planned one; Replay resolves
//!    every captured exchange first, and Local creates the FD 3 socket pair
//!    and establishes its namespace;
//! 2. the verified root is rechecked and becomes the only `RootDirectory`;
//! 3. the attempt's one output reservation of ELM1\[8\] bytes is made and the
//!    adapter's standard channels are created (ADR-069 R10 §4.7 and §4.1);
//!    then the typed transient unit is started and its requested state
//!    verified, including the exact `/work` mount, the descriptor layout and
//!    the standard streams;
//! 4. the unit's cgroup is bound, its activation time and the cgroup's
//!    pre-release evidence are read, the attempt is recorded as active, and a
//!    Local admission is bound to it;
//! 5. the launcher barrier releases the adapter, exactly once, before the
//!    watchdog deadline `D`: the unit's `ActiveEnterTimestampMonotonic` plus
//!    the watchdog (ADR-069 R9 §4.6.5), unless a pre-release time the clock
//!    could not report (the admission's TME1 `input` or the baseline
//!    snapshot's `observed-at`) makes the attempt a provider fault that sends
//!    no `ReleaseV1` (R9 Amendment 1 change F); from then on the verified
//!    input is fed to the adapter's stdin and its stdout captured (R10 §4.5
//!    and §4.6), until the attempt's ending stops both;
//! 6. a Local proxy serves FD 3 until the channel ends or the attempt
//!    watchdog closes it, and the unit is observed until its cgroup is empty
//!    or the broker's escalation deadline `D + G` passes, which kills the unit;
//!    systemd's `RuntimeMaxUSec` has stopped it at `D` already. A proxy
//!    protocol failure kills the unit at once and keeps the evidence.
//!
//! Cancellation ([`AttemptCancel`]) is observed from step 5 on: before the
//! release it kills the unit and fails with [`ExecuteError::Cancelled`]; after
//! it, a stop of the unit is requested and the attempt ends
//! [`AttemptEnding::Cancelled`], keeping its cgroup and network evidence for
//! the terminal cleanup's bounded grace and escalation.
//!
//! Any failure after the unit was started terminates it. The result carries
//! the evidence the later signed records need: the ordered NXT1 transcript
//! digests for SPR1 and the proxy termination for the SAU1 terminal
//! classification (#443 signs and classifies). Stopping the unit, unmounting
//! the root, removing the attempt directory and deleting its intent follow in
//! [`crate::finish_attempt`], through the cgroup this call returns.
//!
//! The unit host, the launcher barrier and the Local network are ports, so the
//! composition is exercised without systemd, a launcher or a namespace.

use std::error::Error;
use std::future::Future;
use std::io;
use std::num::NonZeroU32;
use std::os::fd::BorrowedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::future::{join, select, Either};
use futures_util::TryFutureExt as _;
use pos_reference::sandbox_provider_protocol::{
    AttemptEvidenceProfile, CancelSource, LaunchFailure, LocalNetworkAdmission,
    LocalNetworkTermination, NetworkCaptureStore, NetworkCaptureStoreError,
    NetworkEndpointConnector, NetworkExchangePlan, NetworkExchangeTranscript,
    ReplayedNetworkExchange, SandboxExecutionMode, SandboxProviderProtocolError, StartJobResult,
    WATCHDOG_GRACE_NS,
};
use rustix::time::{clock_gettime, ClockId};
use tokio::sync::watch;
use zbus::OwnedFd;

use crate::adapter_stdio::{open_channels, AdapterChannels};
use crate::network_removal::{OwnedConnector, RemovalReport};
use crate::{
    ActiveAttempt, AdapterIo, AdmittedAttempt, BoundLocalProxy, CgroupView, CheckedLocal,
    CheckedRoot, HostServiceChannel, ImageActivationError, LaunchMode, LauncherInvocation,
    LocalNetworkPort, LocalProxyBindError, NetworkReadback, NetworkRemovalFailure,
    OutputReservationRefused, RequestedConfiguration, RequestedConfigurationProperty, ServeError,
    ServedProxy, SetupClass, SetupError, StdioChannelError, SystemdTransientUnitReadback,
    TransientServiceUnitName, TransientUnitLaunchInputs, TransientUnitRequest, UnitStdio,
};

mod terminal_hold;

/// The least time a terminating host call is given, however short the
/// attempt's watchdog.
const MIN_TERMINATION_CALL: Duration = Duration::from_secs(1);

/// The most time a terminating host call is given, however long the attempt's
/// watchdog. An abort is two such calls at worst.
const MAX_TERMINATION_CALL: Duration = Duration::from_secs(10);

/// How often the attempt cgroup is polled for emptiness.
const CGROUP_EMPTY_POLL: Duration = Duration::from_millis(10);
/// The time past its deadline that the last poll of the cgroup is given to read the stop-post
/// control process, so a cgroup down to that helper alone is still judged empty.
const HELD_READ_GRACE: Duration = Duration::from_millis(100);

/// How long after the watchdog deadline `D` the broker escalates (ADR-069 R9
/// §4.6.5, `G`): systemd's `RuntimeMaxUSec` stops the unit at `D`, so a kill
/// at `D` itself would race the enforcer it backs up. It is the classifier's
/// grace, so a kill at `D + G` follows a terminal snapshot at or after `D - G`.
const ESCALATION_GRACE: Duration = Duration::from_nanos(WATCHDOG_GRACE_NS);

/// The systemd operations the execute path needs, behind one port.
///
/// The production implementation is the typed D-Bus transport.
pub trait UnitHost {
    /// The verified start, with its requested-state readback: the attempt's
    /// RQE1.
    type Started: RequestedConfiguration + Send + Sync;
    /// The retained handle on the attempt cgroup.
    type Cgroup: UnitCgroup + Send;
    /// The host's failure type.
    type Error: Error + Send + Sync + 'static;
    /// An owned, `'static` handle that can kill a unit after the execute
    /// future was dropped.
    type Killer: UnitKiller;
    /// The resource evidence taken after the cgroup is bound and before the
    /// release.
    type Evidence: Send;

    /// A handle for `SubmissionGuard`'s best-effort kill.
    fn killer(&self) -> Self::Killer;

    /// What a start that failed with `error` observed: systemd's start-job
    /// result and the requested-state readback the verifier rejected.
    fn start_failure(error: &Self::Error) -> StartFailure;

    /// Submit the compiled request and verify its requested state.
    fn start(
        &self,
        unit_name: TransientServiceUnitName,
        request: TransientUnitRequest,
    ) -> impl Future<Output = Result<Self::Started, Self::Error>> + Send;

    /// Bind the started unit to its kernel cgroup.
    fn bind_cgroup(
        &self,
        started: &Self::Started,
    ) -> impl Future<Output = Result<Self::Cgroup, Self::Error>> + Send;

    /// Read when the started unit became active and take the bound cgroup's
    /// pre-release evidence.
    ///
    /// The first value is the unit's `ActiveEnterTimestampMonotonic` in
    /// `CLOCK_MONOTONIC` nanoseconds: the anchor of the watchdog deadline.
    fn release_evidence(
        &self,
        started: &Self::Started,
        cgroup: &Self::Cgroup,
    ) -> impl Future<Output = Result<(u64, Self::Evidence), Self::Error>> + Send;

    /// Whether every provider clock read in `evidence` reported a time: the
    /// baseline snapshot's `observed-at`. A failed read is a provider fault,
    /// so `ReleaseV1` is not sent (ADR-069 R9 Amendment 1 change F).
    fn evidence_timed(evidence: &Self::Evidence) -> bool;

    /// Request a stop, replacing a queued start job. The caller observes termination.
    fn stop(
        &self,
        unit_name: TransientServiceUnitName,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Send SIGKILL to every process of the unit.
    fn kill(
        &self,
        unit_name: TransientServiceUnitName,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Send SIGKILL to the main process of the unit only, which spares a stop-post helper.
    fn kill_main(
        &self,
        unit_name: TransientServiceUnitName,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// The control process of the unit's stop-post helper while the unit is held in it.
    fn control_pid(
        &self,
        unit_name: &TransientServiceUnitName,
    ) -> impl Future<Output = Option<NonZeroU32>> + Send;
}

/// A `'static` handle that kills one unit, used when an execution is dropped.
pub trait UnitKiller: Send + 'static {
    /// Best-effort SIGKILL and stop of `unit_name`; failures are not reported
    /// because nothing is left to report them to.
    fn kill(self, unit_name: TransientServiceUnitName) -> impl Future<Output = ()> + Send;
}

/// The attempt cgroup operations the execute path needs.
pub trait UnitCgroup {
    /// The cgroup's failure type.
    type Error: Error + Send + Sync + 'static;

    /// Whether no process remains in the attempt cgroup other than `held`, the unit's stop-post
    /// control process.
    ///
    /// # Errors
    /// Fails if the cgroup cannot be read.
    fn is_empty_except(&mut self, held: Option<NonZeroU32>) -> Result<bool, Self::Error>;

    /// Kill every process of the attempt cgroup other than `held`.
    ///
    /// # Errors
    /// Fails if the kill cannot be issued.
    fn kill_except(&mut self, held: Option<NonZeroU32>) -> Result<(), Self::Error>;

    /// The device and inode of the cgroup directory bound to the unit.
    ///
    /// The prepared directory records it, so its terminal cleanup accepts
    /// stop evidence only for the cgroup this execution bound.
    fn identity(&self) -> (u64, u64);

    /// The held cgroup directory, through which the kernel observation reads
    /// `cgroup.procs`.
    fn directory(&self) -> BorrowedFd<'_>;
}

/// The launcher barrier of ADR-069 section 6, behind one port.
///
/// The implementation owns the release channel, the single-use nonce and the
/// signed `ReleaseV1`.
pub trait LaunchBarrier {
    /// The barrier's failure type.
    type Error: Error + Send + Sync + 'static;
    /// What the release established, whether it released or not.
    type Evidence: Send;

    /// Validate the complete admitted context, then provide its exact LPV1
    /// invocation and hand over the unit's release descriptor once.
    ///
    /// # Errors
    /// Fails if the parameters cannot be encoded.
    fn prepare(
        &mut self,
        attempt: &AdmittedAttempt,
    ) -> Result<(LauncherInvocation, OwnedFd), Self::Error>;

    /// Await `ReadyV1`, recheck every binding, and send exactly one
    /// `ReleaseV1`, all before the attempt's deadline. `cgroup` is the
    /// attempt's bound cgroup, which the kernel observation reads. `network`
    /// is a Local attempt's established network, whose readback the KOE1
    /// records (ADR-069 R14 §3.2).
    ///
    /// # Errors
    /// Fails, releasing nothing, if the launcher is not ready in time, any
    /// binding differs, or the release cannot be sent.
    fn release(
        &mut self,
        attempt: &ActiveAttempt,
        cgroup: CgroupView<'_>,
        network: Option<&(dyn NetworkReadback + Sync)>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Take what the release established: the accepted `ReadyV1`, the frozen
    /// kernel observation and the `ReleaseV1` sent, as far as it got.
    fn evidence(&mut self) -> Self::Evidence;
}

/// One exchange to resolve from the capture store for a Replay attempt.
///
/// The authorized report supplies the capturing attempt, the exact plan and
/// the NXT1 digest it recorded; retained bytes never choose their own lookup.
#[derive(Clone, Debug)]
pub struct ReplayRequest {
    /// The attempt that captured the exchange.
    pub attempt_id: [u8; 16],
    /// The exact NXP1 plan of the occurrence.
    pub plan: NetworkExchangePlan,
    /// The NXT1 transcript digest the report recorded.
    pub transcript_digest: [u8; 32],
}

/// The planned network behaviour of an attempt; one variant per ADR-069 mode.
#[derive(Debug)]
pub enum ModePlan {
    /// Bounded Local exchanges through the FD 3 proxy.
    Local {
        /// The admission of the exact endpoints and plans.
        admission: Box<LocalNetworkAdmission>,
    },
    /// No network authority and no live descriptor.
    AirGapped,
    /// Offline Replay of captured exchanges, resolved before launch.
    Replay {
        /// The exchanges to resolve, in plan order.
        exchanges: Vec<ReplayRequest>,
    },
    /// Deterministic Fork: no network authority and no live descriptor.
    Fork,
}

impl ModePlan {
    const fn execution_mode(&self) -> SandboxExecutionMode {
        match self {
            Self::Local { .. } => SandboxExecutionMode::Local,
            Self::AirGapped => SandboxExecutionMode::AirGapped,
            Self::Replay { .. } => SandboxExecutionMode::Replay,
            Self::Fork => SandboxExecutionMode::Fork,
        }
    }
}

/// The owner's side of one attempt's cancellation (ADR-069 §4 `cancel`).
///
/// A request is sticky: every [`CancelSignal`] subscribed from this handle
/// observes it, whenever it subscribed. Dropping the handle without a request
/// never cancels. The first request's source is kept: it is TME1
/// `cancel-source` (ADR-069 R9 §4.6.1).
#[derive(Debug)]
pub struct AttemptCancel(watch::Sender<Option<CancelSource>>);

impl AttemptCancel {
    /// A handle on which no cancellation was requested yet.
    #[must_use]
    pub fn new() -> Self {
        Self(watch::Sender::new(None))
    }

    /// Request cancellation from `source`; a later request changes nothing,
    /// so the first source is kept.
    pub fn cancel(&self, source: CancelSource) {
        self.0.send_if_modified(|requested| {
            let first = requested.is_none();
            if first {
                *requested = Some(source);
            }
            first
        });
    }

    /// The source of the first cancellation request, if one was made.
    #[must_use]
    pub fn source(&self) -> Option<CancelSource> {
        *self.0.borrow()
    }

    /// A signal an execution observes.
    #[must_use]
    pub fn signal(&self) -> CancelSignal {
        CancelSignal(self.0.subscribe())
    }
}

impl Default for AttemptCancel {
    fn default() -> Self {
        Self::new()
    }
}

/// One execution's view of its attempt's cancellation.
#[derive(Clone, Debug)]
pub struct CancelSignal(watch::Receiver<Option<CancelSource>>);

impl CancelSignal {
    /// Whether cancellation was requested.
    pub(crate) fn is_requested(&self) -> bool {
        self.0.borrow().is_some()
    }

    /// Finish once cancellation is requested; never, if its handle was
    /// dropped without a request.
    pub(crate) async fn requested(mut self) {
        if self.0.wait_for(Option::is_some).await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Everything one execution needs beyond the ports.
pub struct ExecuteJob {
    /// The facts of the reserved, admitted attempt.
    pub attempt: AdmittedAttempt,
    /// The planned network behaviour; it must match the admitted mode.
    pub mode: ModePlan,
    /// The durable capture store, opened over a root-owned directory.
    pub capture_store: Arc<NetworkCaptureStore>,
    /// The attempt's cancellation, observed from the launcher release on.
    pub cancel: CancelSignal,
}

/// What a start that failed observed (ADR-069 R9 §4.3 and §4.6.1).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StartFailure {
    /// systemd's start-job result, once the job's `JobRemoved` was matched:
    /// TME1 `start-job-result`. `None` when no result was observed, or
    /// systemd named one R9 does not know; that is missing evidence (owner
    /// reading G1, Redmine #443 journal 22723).
    pub job: Option<StartJobResult>,
    /// The complete requested-state readback the verifier rejected: RQE1
    /// status 2. `None` when the readback could not be obtained.
    pub readback: Option<Vec<SystemdTransientUnitReadback>>,
}

/// A unit start that was requested and not verified: TME1 progress 1 with
/// its `start-job-result`, and RQE1 status 2 or 3 with the requested
/// properties (ADR-069 R9 §4.3).
#[derive(Debug, thiserror::Error)]
#[error("the unit's start was not verified")]
pub struct UnverifiedStart {
    requested: Vec<RequestedConfigurationProperty>,
    observed: StartFailure,
    #[source]
    cause: Box<dyn Error + Send + Sync>,
}

impl UnverifiedStart {
    /// The properties submitted to `StartTransientUnit`: RQE1 `requested`.
    #[must_use]
    pub fn requested(&self) -> &[RequestedConfigurationProperty] {
        &self.requested
    }

    /// What the failed start observed.
    #[must_use]
    pub const fn observed(&self) -> &StartFailure {
        &self.observed
    }
}

/// Why an execution could not start or continue.
#[derive(Debug, thiserror::Error)]
pub enum ExecuteError {
    /// Terminal capture, helper retirement or settling could not be proved.
    #[error("released terminal capture could not be proved")]
    TerminalCapture(#[source] Box<dyn Error + Send + Sync>),
    /// This prepared directory's execution ownership was already consumed,
    /// or terminal cleanup fenced it before the unit start was requested.
    #[error("the attempt already has an execution owner")]
    AttemptAlreadyClaimed,
    /// Another execution, from another directory prepared for the same
    /// admitted input, already made the attempt's one output reservation.
    #[error("the attempt's output was already reserved")]
    OutputAlreadyReserved,
    /// The staging ledger refused the attempt's output reservation, so the
    /// unit was not started (TME1 `launch-failure` 3 or 5, R10 §4.7).
    #[error("the attempt's output reservation was refused")]
    OutputReservation(#[source] OutputReservationRefused),
    /// The adapter's standard channels could not be created, so the unit
    /// was not started (TME1 `launch-failure` 4, R10 §4.1).
    #[error("the adapter's standard channels could not be created")]
    StdioChannel(#[source] StdioChannelError),
    /// The authenticated limits cannot be enforced exactly on systemd.
    #[error(transparent)]
    Limits(#[from] crate::SystemdServiceLimitsError),
    /// The directory was prepared for another attempt or SIM1.
    #[error("the attempt directory belongs to another attempt")]
    DirectoryIdentity,
    /// The planned mode is not the admitted launch policy's mode.
    #[error("the planned mode differs from the admitted launch policy")]
    ModeMismatch,
    /// A Replay exchange is missing or does not match its authority.
    #[error("a replayed exchange is unavailable")]
    ReplayUnavailable(#[source] NetworkCaptureStoreError),
    /// The Local network could not be established.
    #[error(transparent)]
    Network(NetworkSetupFailure),
    /// A systemd operation did not finish within its bound.
    #[error("a systemd operation did not finish within its bound")]
    HostTimeout,
    /// The unit's start was requested and not verified in time.
    #[error(transparent)]
    Start(Box<UnverifiedStart>),
    /// The FD 3 socket pair could not be created.
    #[error("the host-service channel could not be created")]
    HostService(#[source] io::Error),
    /// The launcher barrier failed.
    #[error("the launcher barrier failed")]
    Barrier(#[source] Box<dyn Error + Send + Sync>),
    /// The barrier did not release the adapter before the attempt deadline.
    #[error("the launcher barrier did not release before the attempt deadline")]
    ReleaseTimeout,
    /// Cancellation was requested before the barrier released the adapter.
    #[error("the attempt was cancelled before its release")]
    Cancelled,
    /// The clock could not report a time a pre-release record holds: the
    /// admission's TME1 `input` or the baseline snapshot's `observed-at`.
    /// `ReleaseV1` was not sent, and the attempt is a provider fault with no
    /// response (ADR-069 R9 Amendment 1 change F).
    #[error("a pre-release time could not be read")]
    UnreadableClock,
    /// The unit's activation time or the bound cgroup's pre-release evidence
    /// could not be read.
    #[error("the pre-release resource evidence could not be read")]
    Evidence(#[source] Box<dyn Error + Send + Sync>),
    /// The unit's activation time plus the watchdog is no representable
    /// deadline.
    #[error("the watchdog deadline is not representable")]
    Activation,
    /// The verified start is no valid RQE1, so no KOE1 can bind it.
    #[error("the verified start is not a valid RQE1")]
    RequestedConfiguration(#[source] SandboxProviderProtocolError),
    /// The verified root could not be rechecked.
    #[error("the verified root could not be rechecked")]
    Recheck(#[source] ImageActivationError),
    /// The rechecked root is not this attempt's root.
    #[error("the rechecked root belongs to another attempt")]
    RootIdentity,
    /// The attempt cgroup could not be observed.
    #[error("the attempt cgroup could not be observed")]
    Cgroup(#[source] Box<dyn Error + Send + Sync>),
    /// The Local admission could not be bound to the active attempt.
    #[error(transparent)]
    Bind(#[from] LocalProxyBindError),
    /// The Local proxy could not be served.
    #[error(transparent)]
    Serve(#[from] ServeError),
}

impl ExecuteError {
    /// TME1 `launch-failure` of an execution refused before its unit start
    /// by the recheck immediately before it (1), for its output reservation
    /// (3 or 5) or its standard channels (4), ADR-069 R9 §4.6.1 and R10
    /// §4.7 and §4.1, whose unit could not be pinned (2, R9 §4.6.7), whose
    /// Local network or FD 3 channel could not be set up (6) or whose Replay
    /// exchange is unavailable (7, ADR-069 R14 §3.4). `None` for every other
    /// error: the terminal records give those their own codes, and a network
    /// contradiction or any Bind variant but `Namespace` and `Channel` takes
    /// the O6 fallback (code 2, quarantine).
    #[must_use]
    pub fn launch_failure(&self) -> Option<LaunchFailure> {
        self.pre_start_refusal().or_else(|| self.unpinned_unit())
    }

    /// The launch failure of an execution refused before its unit start
    /// (1, 3, 4, 5, 6 or 7).
    fn pre_start_refusal(&self) -> Option<LaunchFailure> {
        match self {
            Self::Recheck(_) | Self::RootIdentity => Some(LaunchFailure::PreStartRecheckFailed),
            Self::OutputReservation(refused) => Some(LaunchFailure::from(*refused)),
            Self::StdioChannel(_) => Some(LaunchFailure::StdioChannelFailed),
            _ => self.setup_refusal(),
        }
    }

    /// The launch failure of a network or Replay setup refused after AGR1
    /// and before the unit start (6 or 7, ADR-069 R14 §3.4): creation,
    /// transport and resource refusals only. Contradictions of the
    /// provider's own state have none, and fall back to O6.
    const fn setup_refusal(&self) -> Option<LaunchFailure> {
        match self {
            Self::HostService(_)
            | Self::Bind(LocalProxyBindError::Namespace | LocalProxyBindError::Channel) => {
                Some(LaunchFailure::NetworkSetupFailed)
            }
            Self::Network(failure) if matches!(failure.class, SetupClass::Creation) => {
                Some(LaunchFailure::NetworkSetupFailed)
            }
            Self::ReplayUnavailable(_) => Some(LaunchFailure::ReplayUnavailable),
            _ => None,
        }
    }

    /// The launch failure of an execution whose unit could not be pinned
    /// (2).
    fn unpinned_unit(&self) -> Option<LaunchFailure> {
        let Self::Cgroup(source) = self else {
            return None;
        };
        source
            .downcast_ref::<crate::SystemdTransientUnitTransportError>()
            .and_then(crate::SystemdTransientUnitTransportError::unit_ref_failure)
    }

    /// The start that was requested and not verified, if this is why the
    /// execution failed.
    #[must_use]
    pub fn unverified_start(&self) -> Option<&UnverifiedStart> {
        match self {
            Self::Start(start) => Some(start),
            _ => None,
        }
    }
}

/// A Local network that could not be set up, with the class its port gave
/// the failure (ADR-069 R14 §3.4).
#[derive(Debug, thiserror::Error)]
#[error("the Local network could not be established")]
pub struct NetworkSetupFailure {
    class: SetupClass,
    #[source]
    source: Box<dyn Error + Send + Sync>,
}

impl NetworkSetupFailure {
    fn new<E: SetupError + Send + Sync + 'static>(error: E) -> Self {
        Self {
            class: error.setup_class(),
            source: Box::new(error),
        }
    }
}

/// What is known of the unit when an execution failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitState {
    /// This call submitted no unit. A prior call may still own the unit.
    NotStarted,
    /// The unit was started or submitted, and SIGKILL was acknowledged for it.
    ///
    /// This is a command acknowledgement, not proof that the cgroup is empty.
    Killed,
    /// The unit was started and could not be killed; it may still run and the
    /// lifecycle must reconcile it.
    KillFailed,
    /// The start did not complete and the kill was not acknowledged. The unit
    /// may or may not exist, so it is neither known to run nor known absent;
    /// the lifecycle (#442) must inventory it.
    Unknown,
}

/// A failed execution, the state of its unit and its retained cgroup.
///
/// Like any error, it is `Send`, `Sync` or `'static` only when the cgroup
/// handle `C`, the evidence `E` and the verified start `S` are; the
/// production types are all three.
#[derive(Debug, thiserror::Error)]
#[error("execution failed with the unit {unit:?}")]
pub struct ExecuteFailure<C, E = (), S = ()> {
    /// Why the execution failed.
    #[source]
    pub error: ExecuteError,
    /// What is known of the unit.
    pub unit: UnitState,
    /// The attempt cgroup bound before the failure, if binding completed.
    ///
    /// The lifecycle controller needs it to prove process emptiness before
    /// terminal cleanup. `None` means no cgroup was bound by this call, so
    /// only restart reconciliation can establish the unit's absence.
    pub cgroup: Option<C>,
    /// The pre-release resource evidence, once it was taken.
    pub evidence: Option<E>,
    /// The verified start, once the unit's start completed: the exact unit
    /// object whose result the terminal evidence reads.
    pub started: Option<S>,
    /// Why the attempt's Local network could not be removed, if it could
    /// not: the attempt's `cleanup.result` is then 1 (ADR-069 R14 N7).
    pub network_removal: Option<NetworkRemovalFailure>,
}

/// How a released attempt ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptEnding {
    /// The attempt cgroup was observed empty before the watchdog expired.
    CgroupEmpty,
    /// The watchdog expired; the unit was killed (acknowledged, not proven).
    WatchdogKilled,
    /// The watchdog expired and the kill could not be issued.
    WatchdogKillFailed,
    /// The Local proxy session ended in a protocol failure; the unit was
    /// killed (acknowledged, not proven) and the evidence kept for the
    /// classifier (#443).
    ProtocolFailureKilled,
    /// The proxy session ended in a protocol failure and the kill could not be
    /// issued.
    ProtocolFailureKillFailed,
    /// Cancellation was requested after the release. A stop of the unit was
    /// requested (not proven): the terminal cleanup's bounded grace,
    /// escalation and emptiness proof follow through the retained cgroup.
    /// Cancellation outranks every other ending (ADR-069 §8).
    Cancelled {
        /// `Some` when the watchdog also expired while the Local proxy was
        /// being joined: whether its SIGKILL was acknowledged.
        watchdog: Option<bool>,
    },
}

/// The network evidence of one attempt, for SPR1 and SAU1.
#[derive(Debug)]
pub enum NetworkEvidence {
    /// No network authority was granted (Air-Gapped and Fork).
    None,
    /// The Local proxy session and whether the watchdog closed the channel.
    Local(ServedProxy),
    /// The captured exchanges resolved for Replay.
    Replay(Vec<ReplayedNetworkExchange>),
}

impl NetworkEvidence {
    /// The ordered NXT1 digests for the SPR1 network transcript field.
    #[must_use]
    pub fn transcript_digests(&self) -> Vec<[u8; 32]> {
        match self {
            Self::None => Vec::new(),
            Self::Local(served) => served
                .session
                .transcripts()
                .iter()
                .map(NetworkExchangeTranscript::digest)
                .collect(),
            Self::Replay(replayed) => replayed
                .iter()
                .map(|exchange| exchange.transcript().digest())
                .collect(),
        }
    }

    /// How the Local proxy session ended, for attempt classification.
    ///
    /// `None` means no Local session, or a clean close at a frame boundary.
    /// A watchdog that closed the channel also reads as a clean close here:
    /// the classifier (#443) must consult [`ServedProxy::watchdog_expired`] as
    /// well. A protocol failure kills the unit
    /// ([`AttemptEnding::ProtocolFailureKilled`]); classifying it is #443's.
    #[must_use]
    pub const fn termination(&self) -> Option<LocalNetworkTermination> {
        match self {
            Self::Local(served) => served.session.termination(),
            Self::None | Self::Replay(_) => None,
        }
    }
}

/// A completed execution.
#[derive(Debug)]
pub struct AttemptExecution<S, C, E = ()> {
    /// The attempt identity.
    pub attempt_id: [u8; 16],
    /// The verified start and its requested-state readback.
    pub started: S,
    /// The retained attempt cgroup, for limit events and emptiness proof.
    pub cgroup: C,
    /// How the attempt ended.
    pub ending: AttemptEnding,
    /// The network evidence.
    pub network: NetworkEvidence,
    /// The pre-release resource evidence.
    pub evidence: E,
    /// The adapter's stdin feed and its fenced stdout capture.
    pub adapter: AdapterIo,
    /// Why the attempt's Local network could not be removed, if it could
    /// not: the attempt's `cleanup.result` is then 1 (ADR-069 R14 N7).
    pub network_removal: Option<NetworkRemovalFailure>,
}

/// The network behaviour prepared before the unit starts.
enum Planned<C> {
    None,
    Local(Box<CheckedLocal<C>>),
    Replay(Vec<ReplayedNetworkExchange>),
}

/// The network behaviour once the active attempt it belongs to is recorded.
enum Bound<C> {
    None,
    Local(Box<BoundLocalProxy>, C),
    Replay(Vec<ReplayedNetworkExchange>),
}

struct Prepared<C> {
    attempt: AdmittedAttempt,
    request: TransientUnitRequest,
    planned: Planned<C>,
    watchdog: Duration,
    store: Arc<NetworkCaptureStore>,
    cancel: CancelSignal,
    channels: AdapterChannels,
}

/// Run one reserved, admitted attempt from its rechecked root to its end.
///
/// `recheck` rechecks, immediately before the unit starts, current authority
/// and the attached root (ADR-087 section 2 step 7) and returns the only
/// `RootDirectory` a unit may use. Production passes
/// `|| root.recheck(&directory, &entry)` with the same entry and directory
/// that built the job's [`AdmittedAttempt`]; the rechecked proof must retain
/// that exact admitted context, so another root or authority is refused. The recheck
/// consumes nothing and does not detach the mount when it fails, and neither
/// does this function: the caller owns the `VerifiedRootMount`, and the
/// attempt lifecycle (#442) detaches or drops it on every terminal path.
///
/// `recheck` blocks: it mounts, reads and verifies. The production barrier
/// wraps its own recheck for the multi-thread runtime (owner decision on
/// `block_in_place`, #441); a caller that passes a slow closure here stalls
/// one worker until it returns.
///
/// After a watchdog expiry the unit is killed while the Local proxy thread is
/// still being joined, so a slow connector cannot delay the kill. A proxy
/// protocol failure kills the unit at once and keeps the session's evidence
/// ([`AttemptEnding::ProtocolFailureKilled`]). If observing the cgroup fails
/// after a Local session, the failure is returned without the session's
/// transcripts.
///
/// The runtime must have its time and I/O drivers enabled: the adapter's
/// standard channels are registered with the I/O driver.
///
/// All attempts reconstructed or cloned from the same prepared directory share
/// one execution claim. It is consumed before preparing any execution resources
/// and never reset by completion, refusal or cancellation. A retry must use a
/// fresh admitted attempt and directory; neither an execution result nor a kill
/// acknowledgement proves that the previous owner's resources are gone.
///
/// Dropping the returned future after the unit was submitted spawns a
/// best-effort kill and stop of that unit on the current runtime, bounded like
/// any other termination, so cancellation does not leave a released-looking
/// unit running. A drop outside a runtime cannot spawn it; the lifecycle
/// (#442) reconciles any unit left behind.
///
/// A Local network that could not be removed, on any path that dropped it,
/// is returned as `network_removal` of the result, whether the execution
/// completed or failed (ADR-069 R14 N7); a connector still owned when the
/// execution returns counts as one that could not be removed.
///
/// # Errors
/// An [`ExecuteFailure`] names the error and what is known of the unit. Any
/// failure after the unit was submitted kills it. A failure after the cgroup
/// was bound returns that cgroup, so the controller can prove it empty.
pub async fn execute<H, B, N>(
    host: &H,
    barrier: &mut B,
    network: &N,
    job: ExecuteJob,
    recheck: impl FnOnce() -> Result<CheckedRoot, ImageActivationError> + Send,
) -> Result<AttemptExecution<H::Started, H::Cgroup, H::Evidence>, Failure<H>>
where
    H: UnitHost + Sync,
    B: LaunchBarrier + Send,
    N: LocalNetworkPort + Sync,
{
    std::future::ready(
        job.attempt
            .claim_execution()
            .map_err(|error| ExecuteFailure {
                network_removal: None,
                error,
                unit: UnitState::NotStarted,
                cgroup: None,
                evidence: None,
                started: None,
            }),
    )
    .and_then(|()| async move {
        let mut guard = SubmissionGuard::new();
        let report = RemovalReport::default();
        let result = drive(host, barrier, network, job, recheck, &mut guard, &report).await;
        guard.disarm();
        // Every path that dropped the network has run by now (R14 N7).
        with_removal(result, &report)
    })
    .await
}

/// `result`, with the first network removal failure of the execution.
fn with_removal<S, C, E>(
    result: Result<AttemptExecution<S, C, E>, ExecuteFailure<C, E, S>>,
    report: &RemovalReport,
) -> Result<AttemptExecution<S, C, E>, ExecuteFailure<C, E, S>> {
    let network_removal = report.take();
    match result {
        Ok(execution) => Ok(AttemptExecution {
            network_removal,
            ..execution
        }),
        Err(failure) => Err(ExecuteFailure {
            network_removal,
            ..failure
        }),
    }
}

/// The failure of an execution over the host `H`.
type Failure<H> =
    ExecuteFailure<<H as UnitHost>::Cgroup, <H as UnitHost>::Evidence, <H as UnitHost>::Started>;

/// The wall-clock bounds of one attempt: the unit's watchdog deadline for the
/// steps before and during the run, and a fixed bound (the watchdog clamped to
/// [`MIN_TERMINATION_CALL`] and [`MAX_TERMINATION_CALL`]) for each
/// termination call, which must still run after the deadline passed.
#[derive(Clone, Copy)]
struct Bounds {
    deadline: Instant,
    call: Duration,
}

/// Whether the unit is known to exist when an execution is aborted.
#[derive(Clone, Copy)]
enum Submission {
    /// The start completed.
    Confirmed,
    /// The start failed or timed out; the unit may or may not exist.
    Unconfirmed,
}

struct ReleasedUnit<S, C, E, N> {
    active: ActiveAttempt,
    started: S,
    cgroup: C,
    evidence: E,
    bound: Bound<N>,
    store: Arc<NetworkCaptureStore>,
    bounds: Bounds,
    cancel: CancelSignal,
    channels: AdapterChannels,
}

#[derive(Clone, Copy)]
struct PrepareUnit<'a> {
    report: &'a RemovalReport,
    profile: AttemptEvidenceProfile,
}

type Released<H, N> = ReleasedUnit<
    <H as UnitHost>::Started,
    <H as UnitHost>::Cgroup,
    <H as UnitHost>::Evidence,
    OwnedConnector<<N as LocalNetworkPort>::Connector>,
>;

async fn drive<H, B, N>(
    host: &H,
    barrier: &mut B,
    network: &N,
    job: ExecuteJob,
    recheck: impl FnOnce() -> Result<CheckedRoot, ImageActivationError> + Send,
    guard: &mut SubmissionGuard<H::Killer>,
    report: &RemovalReport,
) -> Result<AttemptExecution<H::Started, H::Cgroup, H::Evidence>, Failure<H>>
where
    H: UnitHost + Sync,
    B: LaunchBarrier + Send,
    N: LocalNetworkPort + Sync,
{
    let ReleasedUnit {
        active,
        started,
        mut cgroup,
        evidence,
        bound,
        store,
        bounds,
        cancel,
        channels,
    } = release_unit(
        host,
        barrier,
        network,
        job,
        recheck,
        guard,
        PrepareUnit {
            report,
            profile: AttemptEvidenceProfile::Historical,
        },
    )
    .await?;
    let unit = active.unit_name();
    // The feed and the capture run from the release to the attempt's ending.
    let (ended, on_end) = watch::channel(None);
    let supervision = async {
        let supervised = supervise(host, unit, &mut cgroup, bound, store, bounds, cancel).await;
        let ending = supervised.as_ref().ok().map(|(_, ending)| *ending);
        let empty = observed_empty(host, unit, &mut cgroup, ending, bounds.call).await;
        ended.send_replace(Some(empty));
        supervised
    };
    let (supervised, adapter) = join(supervision, channels.run(on_end)).await;
    let (network, finish) = match supervised {
        Ok(supervised) => supervised,
        Err(error) => {
            let aborted = abort(
                host,
                unit,
                Some(cgroup),
                error,
                Submission::Confirmed,
                bounds,
            );
            return Err(reached(aborted.await, started, Some(evidence)));
        }
    };
    Ok(AttemptExecution {
        network_removal: None,
        attempt_id: active.attempt_id(),
        started,
        cgroup,
        ending: finish.ending(),
        network,
        evidence,
        adapter,
    })
}

async fn release_unit<H, B, N>(
    host: &H,
    barrier: &mut B,
    network: &N,
    job: ExecuteJob,
    recheck: impl FnOnce() -> Result<CheckedRoot, ImageActivationError> + Send,
    guard: &mut SubmissionGuard<H::Killer>,
    prepare_unit: PrepareUnit<'_>,
) -> Result<Released<H, N>, Failure<H>>
where
    H: UnitHost + Sync,
    B: LaunchBarrier + Send,
    N: LocalNetworkPort + Sync,
{
    #[cfg(feature = "test-support")]
    crate::report_release_step(job.attempt.unit_name().as_str(), "preparing");
    let prepared =
        prepare(barrier, network, job, recheck, prepare_unit).map_err(|error| ExecuteFailure {
            network_removal: None,
            error,
            unit: UnitState::NotStarted,
            cgroup: None,
            evidence: None,
            started: None,
        })?;
    let Prepared {
        attempt,
        request,
        planned,
        watchdog,
        store,
        cancel,
        channels,
    } = prepared;
    let unit = attempt.unit_name().clone();
    let bounds = Bounds {
        deadline: Instant::now() + watchdog,
        call: watchdog.clamp(MIN_TERMINATION_CALL, MAX_TERMINATION_CALL),
    };
    #[cfg(feature = "test-support")]
    crate::report_release_step(unit.as_str(), "submitting");
    let (started, cgroup, evidence, anchored, requested) =
        submit_anchored(host, &attempt, request, bounds, watchdog, guard).await?;
    #[cfg(feature = "test-support")]
    crate::report_release_step(unit.as_str(), "started and anchored");
    let timed = pre_release_timed::<H>(&attempt, &evidence);
    let active = ActiveAttempt::record(attempt, anchored.release, requested);
    let bound = bind_planned(planned);
    let refused = release_timed(
        barrier,
        &active,
        CgroupView::new(cgroup.directory(), cgroup.identity()),
        timed,
        (anchored.release, cancel.clone()),
        readback_of(&bound),
    )
    .await;
    #[cfg(feature = "test-support")]
    crate::report_release_step(
        unit.as_str(),
        &format!("release done refused={}", refused.is_some()),
    );
    let bounds = anchored.bounds;
    if let Some(error) = refused {
        let aborted = abort(
            host,
            &unit,
            Some(cgroup),
            error,
            Submission::Confirmed,
            bounds,
        );
        return Err(reached(aborted.await, started, Some(evidence)));
    }
    Ok(ReleasedUnit {
        active,
        started,
        cgroup,
        evidence,
        bound,
        store,
        bounds,
        cancel,
        channels,
    })
}

/// Whether the clock reported every time a pre-release record holds: the
/// admission's TME1 `input` and the baseline snapshot's `observed-at` (R9
/// Amendment 1 change F).
fn pre_release_timed<H: UnitHost>(attempt: &AdmittedAttempt, evidence: &H::Evidence) -> bool {
    attempt.input_recorded() && H::evidence_timed(evidence)
}

/// Release the adapter, or why not. A pre-release time that could not be
/// read sends no `ReleaseV1` at all (R9 Amendment 1 change F). Otherwise the
/// release must arrive before the attempt deadline (ADR-069), whatever the
/// port does, and is abandoned once cancellation is requested.
async fn release_timed<B: LaunchBarrier>(
    barrier: &mut B,
    active: &ActiveAttempt,
    cgroup: CgroupView<'_>,
    timed: bool,
    (deadline, cancel): (Instant, CancelSignal),
    network: Option<&(dyn NetworkReadback + Sync)>,
) -> Option<ExecuteError> {
    if !timed {
        return Some(ExecuteError::UnreadableClock);
    }
    let release = barrier.release(active, cgroup, network);
    let released = until(deadline, unless(cancel, release)).await;
    released.map_or(Some(ExecuteError::ReleaseTimeout), refusal)
}

/// The deadlines of a released attempt, anchored on the unit's activation.
#[derive(Clone, Copy)]
struct Anchored {
    /// `D`: the activation plus the watchdog, when systemd's `RuntimeMaxUSec`
    /// stops the unit. The release must arrive before it.
    release: Instant,
    /// The supervision bounds, whose deadline is `D + G`: the broker kills
    /// only after systemd's own timeout had its chance.
    bounds: Bounds,
}

/// A verified, anchored start: the start, its cgroup, its pre-release
/// evidence, its deadlines and its RQE1 digest.
type Submitted<H> = (
    <H as UnitHost>::Started,
    <H as UnitHost>::Cgroup,
    <H as UnitHost>::Evidence,
    Anchored,
    [u8; 32],
);

/// Submit the claimed attempt and bind its cgroup, then read the unit's
/// activation and the cgroup's pre-release evidence and record the start as
/// RQE1. A failure of the read or of the record kills the unit.
async fn submit_anchored<H>(
    host: &H,
    attempt: &AdmittedAttempt,
    request: TransientUnitRequest,
    bounds: Bounds,
    watchdog: Duration,
    guard: &mut SubmissionGuard<H::Killer>,
) -> Result<Submitted<H>, Failure<H>>
where
    H: UnitHost + Sync,
{
    let (started, cgroup) = submit_claimed(host, attempt, request, bounds, guard).await?;
    let read = until(bounds.deadline, host.release_evidence(&started, &cgroup)).await;
    let anchored = read
        .ok_or(ExecuteError::HostTimeout)
        .and_then(|read| read.map_err(|error| ExecuteError::Evidence(Box::new(error))))
        .and_then(|(activated, evidence)| {
            anchor(activated, watchdog, bounds.call).map(|anchored| (evidence, anchored))
        })
        .and_then(|(evidence, anchored)| {
            // The verified start, recorded as the attempt's RQE1.
            started
                .requested_configuration_evidence(attempt.attempt_id(), attempt.grant_digest())
                .map(|requested| (evidence, anchored, requested.digest()))
                .map_err(ExecuteError::RequestedConfiguration)
        });
    match anchored {
        Ok((evidence, anchored, requested)) => Ok((started, cgroup, evidence, anchored, requested)),
        Err(error) => {
            let unit = attempt.unit_name();
            let cgroup = Some(cgroup);
            let aborted = abort(host, unit, cgroup, error, Submission::Confirmed, bounds).await;
            Err(reached(aborted, started, None))
        }
    }
}

/// `D` and `D + G` for a unit activated at `activated_ns` with `watchdog`.
fn anchor(activated_ns: u64, watchdog: Duration, call: Duration) -> Result<Anchored, ExecuteError> {
    u64::try_from(watchdog.as_nanos())
        .ok()
        .and_then(|watchdog| activated_ns.checked_add(watchdog))
        .and_then(instant_at_monotonic)
        .and_then(|release| {
            release
                .checked_add(ESCALATION_GRACE)
                .map(|deadline| Anchored {
                    release,
                    bounds: Bounds { deadline, call },
                })
        })
        .ok_or(ExecuteError::Activation)
}

/// The [`Instant`] at `CLOCK_MONOTONIC` time `target_ns`, which may be past:
/// the clock's origin as an [`Instant`], plus `target_ns`.
fn instant_at_monotonic(target_ns: u64) -> Option<Instant> {
    // Sample the absolute clock first, as the release window does.
    let now = clock_gettime(ClockId::Monotonic);
    let instant = Instant::now();
    u64::try_from(now.tv_sec)
        .ok()
        .zip(u32::try_from(now.tv_nsec).ok())
        .map(|(seconds, nanoseconds)| Duration::new(seconds, nanoseconds))
        .and_then(|elapsed| instant.checked_sub(elapsed))
        .and_then(|origin| origin.checked_add(Duration::from_nanos(target_ns)))
}

/// `failure` with the verified start and any pre-release evidence taken
/// before it.
fn reached<C, E, S>(
    failure: ExecuteFailure<C, E, S>,
    started: S,
    evidence: Option<E>,
) -> ExecuteFailure<C, E, S> {
    ExecuteFailure {
        evidence,
        started: Some(started),
        ..failure
    }
}

/// Record the submission of the claimed attempt, then submit its unit and
/// record the cgroup it bound. Terminal cleanup may have fenced the attempt
/// since it was claimed; then nothing is submitted.
async fn submit_claimed<H>(
    host: &H,
    attempt: &AdmittedAttempt,
    request: TransientUnitRequest,
    bounds: Bounds,
    guard: &mut SubmissionGuard<H::Killer>,
) -> Result<(H::Started, H::Cgroup), Failure<H>>
where
    H: UnitHost + Sync,
{
    if let Err(error) = attempt.submit_execution() {
        return Err(ExecuteFailure {
            network_removal: None,
            error,
            unit: UnitState::NotStarted,
            cgroup: None,
            evidence: None,
            started: None,
        });
    }
    let unit = attempt.unit_name();
    guard.arm(host.killer(), unit.clone(), bounds.call);
    let submitted = submit(host, unit, request, bounds).await;
    submitted.map(|(started, cgroup)| {
        attempt.bind_execution_cgroup(cgroup.identity());
        (started, cgroup)
    })
}

/// Submit the unit and bind its cgroup, both before the attempt deadline. A
/// failure of either kills the unit.
async fn submit<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    request: TransientUnitRequest,
    bounds: Bounds,
) -> Result<(H::Started, H::Cgroup), Failure<H>>
where
    H: UnitHost + Sync,
{
    // RQE1 `requested` of a start that is not verified (R9 §4.3).
    let requested = request.requested_configuration();
    let (observed, cause) = match until(bounds.deadline, host.start(unit.clone(), request)).await {
        Some(Ok(started)) => return bind(host, unit, started, bounds).await,
        Some(Err(error)) => (
            H::start_failure(&error),
            Box::new(error) as Box<dyn Error + Send + Sync>,
        ),
        None => (
            StartFailure::default(),
            Box::new(ExecuteError::HostTimeout) as Box<dyn Error + Send + Sync>,
        ),
    };
    let error = ExecuteError::Start(Box::new(UnverifiedStart {
        requested,
        observed,
        cause,
    }));
    Err(abort(host, unit, None, error, Submission::Unconfirmed, bounds).await)
}

/// Bind the verified start's cgroup before the attempt deadline. A failure
/// kills the unit.
async fn bind<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    started: H::Started,
    bounds: Bounds,
) -> Result<(H::Started, H::Cgroup), Failure<H>>
where
    H: UnitHost + Sync,
{
    let bound = until(bounds.deadline, host.bind_cgroup(&started)).await;
    match bound {
        Some(Ok(cgroup)) => Ok((started, cgroup)),
        Some(Err(error)) => {
            let error = ExecuteError::Cgroup(Box::new(error));
            let aborted = abort(host, unit, None, error, Submission::Confirmed, bounds).await;
            Err(reached(aborted, started, None))
        }
        None => {
            let error = ExecuteError::HostTimeout;
            let aborted = abort(host, unit, None, error, Submission::Confirmed, bounds).await;
            Err(reached(aborted, started, None))
        }
    }
}

/// Await `future` until `deadline`; `None` if it did not finish by then.
async fn until<T>(deadline: Instant, future: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), future)
        .await
        .ok()
}

/// Why a release that ended before the deadline was refused: the barrier
/// failed, or cancellation came first (`None`); `None` when it released.
fn refusal<E>(released: Option<Result<(), E>>) -> Option<ExecuteError>
where
    E: Error + Send + Sync + 'static,
{
    match released {
        Some(Ok(())) => None,
        Some(Err(error)) => Some(ExecuteError::Barrier(Box::new(error))),
        None => Some(ExecuteError::Cancelled),
    }
}

/// Await `future` unless cancellation is requested first; `None` then. A
/// request already made wins over a ready `future`.
async fn unless<T>(cancel: CancelSignal, future: impl Future<Output = T>) -> Option<T> {
    match select(std::pin::pin!(cancel.requested()), std::pin::pin!(future)).await {
        Either::Left(((), _)) => None,
        Either::Right((output, _)) => Some(output),
    }
}

/// Await `future` for at most `limit`; `None` if it did not finish in time.
async fn within<T>(limit: Duration, future: impl Future<Output = T>) -> Option<T> {
    tokio::time::timeout(limit, future).await.ok()
}

/// Kills a submitted unit when an execution is dropped before it finished.
///
/// It is armed just before the unit is submitted and disarmed when the
/// execution returns, so only a dropped (cancelled) execution fires it.
struct SubmissionGuard<K: UnitKiller> {
    pending: Option<(K, TransientServiceUnitName, Duration)>,
}

impl<K: UnitKiller> SubmissionGuard<K> {
    const fn new() -> Self {
        Self { pending: None }
    }

    fn arm(&mut self, killer: K, unit: TransientServiceUnitName, bound: Duration) {
        self.pending = Some((killer, unit, bound));
    }

    fn disarm(&mut self) {
        self.pending = None;
    }
}

impl<K: UnitKiller> Drop for SubmissionGuard<K> {
    fn drop(&mut self) {
        if let (Some((killer, unit, bound)), Ok(runtime)) =
            (self.pending.take(), tokio::runtime::Handle::try_current())
        {
            runtime.spawn(async move {
                within(bound, killer.kill(unit)).await;
            });
        }
    }
}

fn prepare<B, N>(
    barrier: &mut B,
    network: &N,
    job: ExecuteJob,
    recheck: impl FnOnce() -> Result<CheckedRoot, ImageActivationError>,
    options: PrepareUnit<'_>,
) -> Result<Prepared<OwnedConnector<N::Connector>>, ExecuteError>
where
    B: LaunchBarrier,
    N: LocalNetworkPort,
{
    let PrepareUnit { report, profile } = options;
    let ExecuteJob {
        attempt,
        mode,
        capture_store,
        cancel,
    } = job;
    let service_limits = attempt.service_limits().map_err(ExecuteError::Limits)?;
    if mode.execution_mode() != attempt.mode() {
        return Err(ExecuteError::ModeMismatch);
    }
    let (launch_mode, planned) = match mode {
        ModePlan::Local { admission } => {
            let (adapter_end, channel) = HostServiceChannel::pair(attempt.attempt_id())
                .map_err(ExecuteError::HostService)?;
            let established = network
                .establish(attempt.attempt_id(), &admission.planned_endpoints())
                .map(|established| established.owned_by(report))
                .map_err(|error| {
                    // A network the failed setup could not remove is owed
                    // to the cleanup record (R14 N7).
                    if let Some(removal) = error.removal() {
                        report.record(removal);
                    }
                    ExecuteError::Network(NetworkSetupFailure::new(error))
                })?;
            // A bad admission, namespace or channel never reaches the start.
            let checked = attempt.check_local(*admission, established, channel)?;
            (
                LaunchMode::Local {
                    host_service: adapter_end,
                },
                Planned::Local(Box::new(checked)),
            )
        }
        ModePlan::AirGapped => (LaunchMode::AirGapped, Planned::None),
        ModePlan::Fork => (LaunchMode::Fork, Planned::None),
        ModePlan::Replay { exchanges } => (
            LaunchMode::Replay,
            Planned::Replay(resolve_replay(&capture_store, &exchanges)?),
        ),
    };
    let (invocation, release) = barrier
        .prepare(&attempt)
        .map_err(|error| ExecuteError::Barrier(Box::new(error)))?;
    #[cfg(feature = "test-support")]
    crate::report_release_step(attempt.unit_name().as_str(), "barrier prepared");
    let (checked, stdio, channels) = recheck_and_open(&attempt, recheck)?;
    let inputs = TransientUnitLaunchInputs::new(
        checked,
        attempt.launcher_source(),
        launch_mode,
        release,
        invocation,
        stdio,
    );
    Ok(Prepared {
        request: TransientUnitRequest::compile(
            inputs,
            attempt.system_call_filter(),
            &service_limits,
            profile,
        ),
        watchdog: service_limits.watchdog(),
        attempt,
        planned,
        store: capture_store,
        cancel,
        channels,
    })
}

/// The last steps before the unit start (R10 §4.9 step 2): the root
/// recheck, then the attempt's output reservation and the adapter's standard
/// channels, so nothing else separates the recheck from the start.
fn recheck_and_open(
    attempt: &AdmittedAttempt,
    recheck: impl FnOnce() -> Result<CheckedRoot, ImageActivationError>,
) -> Result<(CheckedRoot, UnitStdio, AdapterChannels), ExecuteError> {
    let checked = recheck().map_err(ExecuteError::Recheck)?;
    if !checked.matches_attempt(attempt) {
        return Err(ExecuteError::RootIdentity);
    }
    let payload = attempt.payload();
    let (charge, (stdio, provider)) = payload
        .reserve_output()
        .ok_or(ExecuteError::OutputAlreadyReserved)
        .and_then(|reserved| reserved.map_err(ExecuteError::OutputReservation))
        .and_then(|charge| {
            open_channels()
                .map(|channels| (charge, channels))
                .map_err(ExecuteError::StdioChannel)
        })?;
    let channels = AdapterChannels::new(
        provider,
        payload,
        attempt.output_limit(),
        attempt.input_window_ms(),
        charge,
    );
    Ok((checked, stdio, channels))
}

fn resolve_replay(
    store: &NetworkCaptureStore,
    exchanges: &[ReplayRequest],
) -> Result<Vec<ReplayedNetworkExchange>, ExecuteError> {
    exchanges
        .iter()
        .map(|request| store.replay(request.attempt_id, &request.plan, request.transcript_digest))
        .collect::<Result<Vec<_>, _>>()
        .map_err(ExecuteError::ReplayUnavailable)
}

/// The established network a Local attempt's KOE1 reads back.
fn readback_of<C: NetworkReadback + Sync>(
    bound: &Bound<C>,
) -> Option<&(dyn NetworkReadback + Sync)> {
    match bound {
        Bound::Local(_, connector) => Some(connector),
        Bound::None | Bound::Replay(_) => None,
    }
}

fn bind_planned<C>(planned: Planned<C>) -> Bound<C> {
    match planned {
        Planned::None => Bound::None,
        Planned::Replay(replayed) => Bound::Replay(replayed),
        Planned::Local(checked) => {
            let (binding, connector) = checked.bind();
            Bound::Local(Box::new(binding), connector)
        }
    }
}

/// How the supervision of a released attempt ended.
#[derive(Clone, Copy)]
enum Finish {
    /// The attempt's cgroup was observed empty before the watchdog expired.
    Empty,
    /// The watchdog expired; `killed` is whether SIGKILL was acknowledged.
    Watchdog { killed: bool },
    /// The proxy session ended in a protocol failure and the unit was killed.
    ProtocolFailure { killed: bool },
}

impl Finish {
    const fn ending(self) -> AttemptEnding {
        match self {
            Self::Empty => AttemptEnding::CgroupEmpty,
            Self::Watchdog { killed: true } => AttemptEnding::WatchdogKilled,
            Self::Watchdog { killed: false } => AttemptEnding::WatchdogKillFailed,
            Self::ProtocolFailure { killed: true } => AttemptEnding::ProtocolFailureKilled,
            Self::ProtocolFailure { killed: false } => AttemptEnding::ProtocolFailureKillFailed,
        }
    }
}

/// How a supervision ended: on its own, or by cancellation.
#[derive(Clone, Copy)]
enum Supervised {
    /// The supervision finished without a cancellation.
    Finished(Finish),
    /// Cancellation was requested and a stop of the unit was requested;
    /// whether a watchdog SIGKILL was acknowledged, if the watchdog expired.
    Cancelled { watchdog: Option<bool> },
}

impl Supervised {
    const fn ending(self) -> AttemptEnding {
        match self {
            Self::Finished(finish) => finish.ending(),
            Self::Cancelled { watchdog } => AttemptEnding::Cancelled { watchdog },
        }
    }
}

/// Serve the Local proxy, if any, then observe the cgroup until it is empty or
/// the watchdog expires. A watchdog expiry or a proxy protocol failure kills
/// the unit; the network evidence is kept either way. Cancellation requests a
/// stop of the unit and ends the supervision.
async fn supervise<H, C>(
    host: &H,
    unit: &TransientServiceUnitName,
    cgroup: &mut H::Cgroup,
    bound: Bound<C>,
    store: Arc<NetworkCaptureStore>,
    bounds: Bounds,
    cancel: CancelSignal,
) -> Result<(NetworkEvidence, Supervised), ExecuteError>
where
    H: UnitHost + Sync,
    C: NetworkEndpointConnector + Send + 'static,
{
    let evidence = match bound {
        Bound::None => NetworkEvidence::None,
        Bound::Replay(replayed) => NetworkEvidence::Replay(replayed),
        Bound::Local(binding, connector) => {
            let local = (*binding, connector);
            return serve_local(host, unit, cgroup, local, store, bounds, cancel).await;
        }
    };
    let finish = observe_unless_cancelled(host, unit, cgroup, bounds, cancel).await?;
    Ok((evidence, finish))
}

/// Serve the Local proxy. At the watchdog the unit is killed while the proxy
/// thread is still being joined, so a slow connector cannot delay the kill.
/// Cancellation requests a stop of the unit, which closes the adapter's end
/// of the channel, while the join continues until the session ends or the
/// watchdog closes it; the session's evidence is kept.
async fn serve_local<H, C>(
    host: &H,
    unit: &TransientServiceUnitName,
    cgroup: &mut H::Cgroup,
    (binding, connector): (BoundLocalProxy, C),
    store: Arc<NetworkCaptureStore>,
    bounds: Bounds,
    cancel: CancelSignal,
) -> Result<(NetworkEvidence, Supervised), ExecuteError>
where
    H: UnitHost + Sync,
    C: NetworkEndpointConnector + Send + 'static,
{
    let serving = binding.serve_until_or(
        connector,
        store,
        bounds.deadline,
        sigkill_main(host, unit, bounds.call),
    );
    let ((served, expired), cancelled) =
        stop_on_cancel(host, unit, bounds, cancel.clone(), serving).await;
    let served = served.map_err(ExecuteError::from)?;
    let ended = (served.session.termination(), expired, cancelled);
    let finish = finish_local(host, unit, cgroup, ended, bounds, cancel).await?;
    Ok((NetworkEvidence::Local(served), finish))
}

/// Await `serving` to its end; once cancellation is requested meanwhile,
/// request a stop of the unit first. `true` when it was requested.
async fn stop_on_cancel<H, T>(
    host: &H,
    unit: &TransientServiceUnitName,
    bounds: Bounds,
    cancel: CancelSignal,
    serving: impl Future<Output = T>,
) -> (T, bool)
where
    H: UnitHost + Sync,
{
    let stopping = async move {
        cancel.requested().await;
        request_stop(host, unit, bounds.call).await;
    };
    match select(std::pin::pin!(stopping), std::pin::pin!(serving)).await {
        Either::Left(((), serving)) => (serving.await, true),
        Either::Right((output, _)) => (output, false),
    }
}

/// How a Local session's supervision ends, from how the session ended,
/// whether the watchdog expired during the join and whether cancellation was
/// requested; cancellation outranks every other ending.
async fn finish_local<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    cgroup: &mut H::Cgroup,
    (termination, expired, cancelled): (Option<LocalNetworkTermination>, Option<bool>, bool),
    bounds: Bounds,
    cancel: CancelSignal,
) -> Result<Supervised, ExecuteError>
where
    H: UnitHost + Sync,
{
    let protocol_failure = termination == Some(LocalNetworkTermination::ProtocolFailure);
    let finish = match expired {
        watchdog if cancelled => return Ok(Supervised::Cancelled { watchdog }),
        Some(killed) => {
            // SIGKILL ran during the join.
            finish_unacknowledged_kill(host, unit, Some(cgroup), killed, bounds.call).await;
            Finish::Watchdog { killed }
        }
        None if protocol_failure => Finish::ProtocolFailure {
            killed: kill_attempt(host, unit, cgroup, bounds.call).await,
        },
        None => return observe_unless_cancelled(host, unit, cgroup, bounds, cancel).await,
    };
    Ok(Supervised::Finished(finish))
}

/// Observe the cgroup until it is empty or the watchdog expires, unless
/// cancellation is requested first: then request a stop of the unit instead.
async fn observe_unless_cancelled<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    cgroup: &mut H::Cgroup,
    bounds: Bounds,
    cancel: CancelSignal,
) -> Result<Supervised, ExecuteError>
where
    H: UnitHost + Sync,
{
    match unless(
        cancel,
        wait_cgroup_empty(host, unit, cgroup, bounds.deadline, false),
    )
    .await
    {
        None => {
            request_stop(host, unit, bounds.call).await;
            Ok(Supervised::Cancelled { watchdog: None })
        }
        Some(empty) => Ok(Supervised::Finished(
            observe(host, unit, cgroup, bounds, empty?).await,
        )),
    }
}

/// An empty cgroup ends the attempt; at the watchdog the unit is killed.
async fn observe<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    cgroup: &mut H::Cgroup,
    bounds: Bounds,
    empty: bool,
) -> Finish
where
    H: UnitHost + Sync,
{
    if empty {
        return Finish::Empty;
    }
    Finish::Watchdog {
        killed: kill_attempt(host, unit, cgroup, bounds.call).await,
    }
}

/// Whether the cgroup was observed empty at the attempt's ending, which lets
/// the capture drain its channel (ADR-069 R10 §4.6 (E), m6).
///
/// Ending 0 observed it already. After an acknowledged kill (1, 3 and 6) or a
/// requested stop (5) the cgroup is observed again until it is empty, at most
/// for one termination call. An unacknowledged kill (2, 4 and 7) or a failed
/// supervision (`None`) is never observed: its capture aborts.
async fn observed_empty<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    cgroup: &mut H::Cgroup,
    ending: Option<Supervised>,
    call: Duration,
) -> bool
where
    H: UnitHost + Sync,
{
    match ending.map(Supervised::ending) {
        Some(AttemptEnding::CgroupEmpty) => true,
        Some(
            AttemptEnding::WatchdogKilled
            | AttemptEnding::ProtocolFailureKilled
            | AttemptEnding::Cancelled {
                watchdog: None | Some(true),
            },
        ) => wait_cgroup_empty(host, unit, cgroup, Instant::now() + call, true)
            .await
            .unwrap_or(false),
        None
        | Some(
            AttemptEnding::WatchdogKillFailed
            | AttemptEnding::ProtocolFailureKillFailed
            | AttemptEnding::Cancelled {
                watchdog: Some(false),
            },
        ) => false,
    }
}

/// Request a stop of the unit, bounded by `call`. The request proves nothing;
/// the terminal cleanup stops the unit with grace and escalation and proves
/// its cgroup empty.
async fn request_stop<H>(host: &H, unit: &TransientServiceUnitName, call: Duration)
where
    H: UnitHost + Sync,
{
    within(call, async { host.stop(unit.clone()).await.ok() }).await;
}

/// The stop-post control process of the held unit; unreadable when the host does not answer by
/// `deadline`.
async fn held_process<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    deadline: Instant,
) -> Option<NonZeroU32>
where
    H: UnitHost + Sync,
{
    until(deadline, host.control_pid(unit)).await.flatten()
}

/// Kill every process of the cgroup but the held one, when reaping and a helper holds the unit.
fn reap_except<C: UnitCgroup>(cgroup: &mut C, held: Option<NonZeroU32>, reap: bool) {
    if reap && held.is_some() {
        cgroup.kill_except(held).ok();
    }
}

/// Poll until the cgroup holds nothing but the unit's stop-post control process (`true`) or
/// `deadline` passes (`false`). With `reap`, every other process is killed meanwhile.
async fn wait_cgroup_empty<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    cgroup: &mut H::Cgroup,
    deadline: Instant,
    reap: bool,
) -> Result<bool, ExecuteError>
where
    H: UnitHost + Sync,
{
    loop {
        let held = held_process(host, unit, deadline + HELD_READ_GRACE).await;
        if cgroup
            .is_empty_except(held)
            .map_err(|error| ExecuteError::Cgroup(Box::new(error)))?
        {
            return Ok(true);
        }
        reap_except(cgroup, held, reap);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        tokio::time::sleep(CGROUP_EMPTY_POLL.min(remaining)).await;
    }
}

/// Terminate the unit after `error`, retaining any bound cgroup.
async fn abort<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    mut cgroup: Option<H::Cgroup>,
    error: ExecuteError,
    submission: Submission,
    bounds: Bounds,
) -> Failure<H>
where
    H: UnitHost + Sync,
{
    let killed = kill_everything(host, unit, cgroup.as_mut(), bounds.call).await;
    ExecuteFailure {
        network_removal: None,
        error,
        unit: match (killed, submission) {
            (true, _) => UnitState::Killed,
            (false, Submission::Confirmed) => UnitState::KillFailed,
            (false, Submission::Unconfirmed) => UnitState::Unknown,
        },
        cgroup,
        evidence: None,
        started: None,
    }
}

/// SIGKILL every process of the unit, bounded by `call`; `true` when it was acknowledged.
async fn sigkill<H>(host: &H, unit: &TransientServiceUnitName, call: Duration) -> bool
where
    H: UnitHost + Sync,
{
    within(call, async { host.kill(unit.clone()).await.is_ok() })
        .await
        .unwrap_or(false)
}

/// SIGKILL the unit's main process, bounded by `call`; `true` when it was acknowledged.
async fn sigkill_main<H>(host: &H, unit: &TransientServiceUnitName, call: Duration) -> bool
where
    H: UnitHost + Sync,
{
    within(call, async { host.kill_main(unit.clone()).await.is_ok() })
        .await
        .unwrap_or(false)
}

/// After SIGKILL: kill the cgroup when bound (a synchronous write that returns
/// promptly, so a stalled manager cannot delay it), sparing the stop-post helper `held`, then
/// stop the job, which replaces a queued start and is best effort because the kill covers it.
async fn finish_kill<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    cgroup: Option<&mut H::Cgroup>,
    held: Option<NonZeroU32>,
    call: Duration,
) where
    H: UnitHost + Sync,
{
    if let Some(cgroup) = cgroup {
        cgroup.kill_except(held).ok();
    }
    request_stop(host, unit, call).await;
}

/// SIGKILL the unit's main process at the watchdog or a protocol failure. The stop-post helper
/// that keeps the cgroup for the terminal capture is the control process, so it survives. The
/// unit's `KillSignal=SIGKILL` stop pass kills every other process the moment the main one ends,
/// before the helper starts, and the wait that follows reaps anything that pass missed. The unit
/// is stopped only when the kill was not acknowledged, and the cleanup then spares whatever
/// helper holds the unit by reading it again.
async fn kill_attempt<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    cgroup: &mut H::Cgroup,
    call: Duration,
) -> bool
where
    H: UnitHost + Sync,
{
    let killed = sigkill_main(host, unit, call).await;
    finish_unacknowledged_kill(host, unit, Some(cgroup), killed, call).await;
    killed
}

/// Clean up after a kill that was not acknowledged, sparing the stop-post helper that holds
/// the unit.
async fn finish_unacknowledged_kill<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    cgroup: Option<&mut H::Cgroup>,
    killed: bool,
    call: Duration,
) where
    H: UnitHost + Sync,
{
    if !killed {
        let held = held_process(host, unit, Instant::now() + call).await;
        finish_kill(host, unit, cgroup, held, call).await;
    }
}

/// SIGKILL the unit, kill its cgroup when bound, then stop its job, each host
/// call bounded by `call`; `true` when SIGKILL was acknowledged.
async fn kill_everything<H>(
    host: &H,
    unit: &TransientServiceUnitName,
    cgroup: Option<&mut H::Cgroup>,
    call: Duration,
) -> bool
where
    H: UnitHost + Sync,
{
    let killed = sigkill(host, unit, call).await;
    finish_kill(host, unit, cgroup, None, call).await;
    killed
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
