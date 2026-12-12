//! Typed system-bus submission and requested-state verification.

use std::future::Future;

#[cfg(target_os = "linux")]
use futures_util::TryFutureExt as _;
use futures_util::{Stream, StreamExt};
use zbus::{
    address::{transport::Transport, Address},
    proxy::CacheProperties,
    Connection, Fd, OwnedFd, OwnedObjectPath, OwnedVariant, Variant,
};
#[cfg(target_os = "linux")]
use zbus_systemd::systemd1::UnitProxy;
use zbus_systemd::systemd1::{JobRemovedArgs, JobRemovedStream, ManagerProxy, ServiceProxy};

use crate::{
    AttemptCgroupError, BoundAttemptCgroup, CgroupRoot, SystemdHardeningProperty,
    SystemdHardeningReadbackValue, SystemdHardeningValue, SystemdManagerReadback,
    SystemdManagerReadbackOnlyProperty, SystemdTransientUnitProperty,
    SystemdTransientUnitPropertyAccess, SystemdTransientUnitPropertyKind,
    SystemdTransientUnitReadback, SystemdTransientUnitReadbackValue, SystemdTransientUnitValue,
    TransientUnitRequest, TransientUnitRequestError,
};
use crate::{SystemdDynamicPropertyKind, SystemdOperatingLimitProperty};
use pos_reference::sandbox_provider_protocol::{
    AttemptEvidenceProfile, LaunchFailure, StartJobResult,
};

const START_JOB_MODE: &str = "fail";
// A stop must displace a conflicting queued start job for the same attempt unit.
const STOP_JOB_MODE: &str = "replace";
const KILL_ALL: &str = "all";
const KILL_MAIN: &str = "main";
const SIGKILL: i32 = 9;
const UNIT_PREFIX: &str = "pigloros-attempt-";
const UNIT_SUFFIX: &str = ".service";
const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

mod inventory;
pub use inventory::SystemdAttemptUnitObservation;
#[cfg(target_os = "linux")]
mod provider_units;
mod unit_absence;
pub use unit_absence::SystemdAttemptUnitAbsenceObservation;
mod unit_result;
pub use unit_result::{
    StopPostObservation, SystemdMainExit, SystemdServiceResult, SystemdStopPostObservation,
    SystemdUnitOutcome, SystemdUnitResultError, SystemdUnitResultObservation,
};
#[cfg(target_os = "linux")]
mod unit_pin;
#[cfg(target_os = "linux")]
mod unit_teardown;
#[cfg(target_os = "linux")]
pub use unit_teardown::{SystemdAttemptUnitTeardownError, SystemdAttemptUnitTeardownObservation};
#[cfg(all(test, target_os = "linux"))]
pub use unit_teardown::{TeardownFixture, TeardownManagerCalls, TeardownReset, TeardownStop};

/// The deterministic transient service-unit name for one sandbox attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransientServiceUnitName(String);

impl TransientServiceUnitName {
    /// Derive the collision-resistant unit name from the authoritative attempt ID.
    ///
    /// # Errors
    /// Returns [`TransientServiceUnitNameError::ZeroAttemptId`] when the
    /// identifier is not a valid nonzero attempt identity.
    pub fn from_attempt_id(attempt_id: [u8; 16]) -> Result<Self, TransientServiceUnitNameError> {
        Self::with_prefix(UNIT_PREFIX, attempt_id)
    }

    /// The unit name of one selector-owned provider unit (ADR-069 R12 §7.2):
    /// `pigloros-provider-runtime-<hex(lifecycle-scope-id)>.service` or
    /// `pigloros-provider-recovery-<hex(recovery-lifecycle-scope-id)>.service`.
    #[cfg(target_os = "linux")]
    pub(crate) fn provider_unit(
        family: crate::provider_lifecycle::ProviderUnitFamily,
        scope_id: [u8; 16],
    ) -> Result<Self, TransientServiceUnitNameError> {
        Self::with_prefix(family.prefix(), scope_id)
    }

    fn with_prefix(prefix: &str, id: [u8; 16]) -> Result<Self, TransientServiceUnitNameError> {
        if id == [0; 16] {
            return Err(TransientServiceUnitNameError::ZeroAttemptId);
        }
        let mut name = String::with_capacity(prefix.len() + 32 + UNIT_SUFFIX.len());
        name.push_str(prefix);
        for byte in id {
            name.push(char::from(LOWER_HEX[usize::from(byte >> 4)]));
            name.push(char::from(LOWER_HEX[usize::from(byte & 0x0f)]));
        }
        name.push_str(UNIT_SUFFIX);
        Ok(Self(name))
    }

    /// Return the exact systemd unit name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The exact 32-character component derived from the ID: for an attempt
    /// unit, its attempt-directory name.
    #[must_use]
    pub fn attempt_component(&self) -> &str {
        let end = self.0.len() - UNIT_SUFFIX.len();
        &self.0[end - 32..end]
    }
}

/// Failure to construct a valid transient service-unit name.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TransientServiceUnitNameError {
    /// ADR-069 reserves the all-zero value and requires a nonzero attempt ID.
    #[error("the transient service-unit attempt ID must be nonzero")]
    ZeroAttemptId,
}

/// The typed systemd job identity returned after request submission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemdStartJob(OwnedObjectPath);

impl SystemdStartJob {
    /// Return the exact systemd job object path.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// A systemd unit-job result that cannot authorize the next lifecycle step.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SystemdJobFailure {
    /// The job was explicitly cancelled.
    #[error("systemd cancelled the transient-unit job")]
    Canceled,
    /// The job exceeded its systemd job timeout.
    #[error("the systemd transient-unit job timed out")]
    Timeout,
    /// The job failed.
    #[error("the systemd transient-unit job failed")]
    Failed,
    /// A dependency job failed.
    #[error("a dependency of the systemd transient-unit job failed")]
    Dependency,
    /// systemd skipped the job.
    #[error("systemd skipped the transient-unit job")]
    Skipped,
    /// A newer or malformed manager returned an unrecognized result.
    #[error("systemd returned unknown transient-unit job result {0:?}")]
    Unknown(String),
}

impl SystemdJobFailure {
    /// TME1 `start-job-result`; `None` for a result R9 does not name.
    const fn start_job_result(&self) -> Option<StartJobResult> {
        match self {
            Self::Canceled => Some(StartJobResult::Canceled),
            Self::Timeout => Some(StartJobResult::Timeout),
            Self::Failed => Some(StartJobResult::Failed),
            Self::Dependency => Some(StartJobResult::Dependency),
            Self::Skipped => Some(StartJobResult::Skipped),
            Self::Unknown(_) => None,
        }
    }

    fn from_result(result: String) -> Option<Self> {
        match result.as_str() {
            "done" => None,
            "canceled" => Some(Self::Canceled),
            "timeout" => Some(Self::Timeout),
            "failed" => Some(Self::Failed),
            "dependency" => Some(Self::Dependency),
            "skipped" => Some(Self::Skipped),
            _ => Some(Self::Unknown(result)),
        }
    }
}

struct SystemdJobCompletion {
    job: OwnedObjectPath,
    unit: String,
    result: String,
}

fn decode_job_completion(
    args: Result<JobRemovedArgs<'_>, zbus::Error>,
) -> Result<SystemdJobCompletion, SystemdTransientUnitTransportError> {
    let args = args.map_err(SystemdTransientUnitTransportError::JobSignal)?;
    Ok(SystemdJobCompletion {
        job: args.job().clone(),
        unit: args.unit().clone(),
        result: args.result().clone(),
    })
}

async fn await_job_completion<S>(
    completions: &mut S,
    job_path: &str,
    submitted_name: String,
) -> Result<(), SystemdTransientUnitTransportError>
where
    S: Stream<Item = Result<SystemdJobCompletion, SystemdTransientUnitTransportError>> + Unpin,
{
    loop {
        let completion = completions
            .next()
            .await
            .ok_or(SystemdTransientUnitTransportError::JobSignalEnded)??;
        if completion.job.as_str() != job_path {
            continue;
        }
        if completion.unit != submitted_name {
            return Err(SystemdTransientUnitTransportError::JobIdentityMismatch {
                expected: submitted_name,
                actual: completion.unit,
            });
        }
        if let Some(failure) = SystemdJobFailure::from_result(completion.result) {
            return Err(failure.into());
        }
        return Ok(());
    }
}

/// One exact `StopUnit` job that completed successfully.
///
/// This is a command observation, not unit absence, cgroup emptiness, or full
/// attempt-cleanup evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemdStopJobCompleted {
    unit_name: TransientServiceUnitName,
    job: OwnedObjectPath,
}

impl SystemdStopJobCompleted {
    /// Return the deterministic unit that received the stop command.
    #[must_use]
    pub const fn unit_name(&self) -> &TransientServiceUnitName {
        &self.unit_name
    }

    /// Return the exact completed stop-job object path.
    #[must_use]
    pub fn job_path(&self) -> &str {
        self.job.as_str()
    }
}

/// One successful systemd start whose complete requested state was read back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemdVerifiedStart {
    unit_name: TransientServiceUnitName,
    job: SystemdStartJob,
    unit_path: OwnedObjectPath,
    requested_readback: Vec<SystemdTransientUnitReadback>,
    manager_readback: SystemdManagerReadback,
    requested: Vec<crate::RequestedConfigurationProperty>,
    profile: AttemptEvidenceProfile,
}

impl SystemdVerifiedStart {
    /// Return the requested properties as RQE1 records them, in request
    /// order: RQE1 `requested`, whose readback is
    /// [`Self::requested_readback`] and [`Self::manager_readback`].
    #[must_use]
    pub fn requested_configuration(&self) -> &[crate::RequestedConfigurationProperty] {
        &self.requested
    }

    /// Return the exact transient service-unit name.
    #[must_use]
    pub const fn unit_name(&self) -> &TransientServiceUnitName {
        &self.unit_name
    }

    /// Return the completed systemd start-job identity.
    #[must_use]
    pub const fn job(&self) -> &SystemdStartJob {
        &self.job
    }

    /// Return the exact systemd unit object path used for typed readback.
    #[must_use]
    pub fn unit_path(&self) -> &str {
        self.unit_path.as_str()
    }

    /// Return the complete verified requested-state readback in canonical order.
    #[must_use]
    pub fn requested_readback(&self) -> &[SystemdTransientUnitReadback] {
        &self.requested_readback
    }

    /// Return the separately recorded manager-only effective state.
    #[must_use]
    pub const fn manager_readback(&self) -> &SystemdManagerReadback {
        &self.manager_readback
    }

    /// A start of `unit_name` loaded at `unit_path`, with nothing read back.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn for_test(
        unit_name: TransientServiceUnitName,
        unit_path: &str,
    ) -> zbus::Result<Self> {
        Ok(Self {
            unit_name,
            job: SystemdStartJob(OwnedObjectPath::try_from(
                "/org/freedesktop/systemd1/job/1",
            )?),
            unit_path: OwnedObjectPath::try_from(unit_path)?,
            requested_readback: Vec::new(),
            manager_readback: SystemdManagerReadback::new(
                SystemdManagerReadbackOnlyProperty::RootImagePolicy,
                "",
            ),
            requested: Vec::new(),
            profile: AttemptEvidenceProfile::Historical,
        })
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) const fn with_profile_for_test(mut self, profile: AttemptEvidenceProfile) -> Self {
        self.profile = profile;
        self
    }
}

impl crate::RequestedConfiguration for SystemdVerifiedStart {
    fn requested_configuration_evidence(
        &self,
        attempt_id: [u8; 16],
        agr1_digest: [u8; 32],
    ) -> Result<
        pos_reference::sandbox_provider_protocol::RequestedConfigurationEvidence,
        pos_reference::sandbox_provider_protocol::SandboxProviderProtocolError,
    > {
        crate::verified_requested_configuration(
            attempt_id,
            agr1_digest,
            &self.requested,
            &self.requested_readback,
            &self.manager_readback,
            self.profile,
        )
    }
}

/// Fail-closed failures at the typed transient-unit command boundary.
#[derive(Debug, thiserror::Error)]
pub enum SystemdTransientUnitTransportError {
    /// The process could not establish its privileged system-bus connection.
    #[error("failed to connect to the system D-Bus")]
    Connect(#[source] zbus::Error),
    /// The generated systemd manager proxy could not be constructed.
    #[error("failed to construct the typed systemd manager proxy")]
    Proxy(#[source] zbus::Error),
    /// The systemd manager rejected signal subscription for this connection.
    #[error("failed to subscribe the systemd manager connection")]
    ManagerSubscribe(#[source] zbus::Error),
    /// One closed request value could not be serialized for D-Bus.
    #[error("failed to serialize the typed transient-unit request")]
    Serialization(#[source] zbus::Error),
    /// systemd rejected or failed the typed `StartTransientUnit` call.
    #[error("systemd rejected the transient-unit request")]
    ManagerCall(#[source] zbus::Error),
    /// systemd rejected or failed the typed `StopUnit` call.
    #[error("systemd rejected the transient-unit stop request")]
    StopCall(#[source] zbus::Error),
    /// systemd rejected or failed the typed whole-unit `KillUnit` call.
    #[error("systemd rejected the transient-unit force-kill request")]
    KillCall(#[source] zbus::Error),
    /// The manager rejected or failed the typed attempt-namespace listing.
    #[error("failed to observe the systemd attempt unit namespace")]
    InventoryCall(#[source] zbus::Error),
    /// A listed unit had a noncanonical, duplicate or contradictory identity.
    #[error("systemd attempt unit inventory has an invalid identity")]
    InventoryIdentityMismatch,
    /// The manager's job-completion signal could not be subscribed to.
    #[error("failed to subscribe to systemd transient-unit job completion")]
    JobSignalSubscribe(#[source] zbus::Error),
    /// One job-completion signal had an invalid typed body.
    #[error("failed to decode systemd transient-unit job completion")]
    JobSignal(#[source] zbus::Error),
    /// The job-completion stream ended before the submitted job completed.
    #[error("systemd job-completion stream ended before the transient-unit job completed")]
    JobSignalEnded,
    /// The returned job path was reused for a different unit identity.
    #[error("systemd job completion named {actual:?}, expected {expected:?}")]
    JobIdentityMismatch { expected: String, actual: String },
    /// The matching job did not complete successfully.
    #[error(transparent)]
    JobFailed(#[from] SystemdJobFailure),
    /// The named transient unit could not be resolved to an object path.
    #[error("failed to resolve the systemd transient unit")]
    UnitLookup(#[source] zbus::Error),
    /// No timely exact-name unit-absence observation was obtained.
    #[error("systemd attempt-unit absence deadline elapsed")]
    UnitAbsenceDeadlineElapsed,
    /// The generated typed service proxy could not be constructed.
    #[error("failed to construct the typed systemd service proxy")]
    ServiceProxy(#[source] zbus::Error),
    /// The exact attempt unit could not be identified at cgroup binding time.
    #[error("systemd attempt-unit identity changed before cgroup binding")]
    CgroupUnitMismatch,
    /// A unit without a cgroup is not inactive or failed, so its processes
    /// cannot be proved absent.
    #[error("a systemd attempt unit without a cgroup is not inactive or failed")]
    CgrouplessUnitActive,
    /// The typed service `ControlGroup` property could not be read.
    #[error("failed to read the exact systemd attempt ControlGroup")]
    CgroupReadback(#[source] zbus::Error),
    /// The manager could not reverse-map `ControlGroup` to its unit object.
    #[error("failed to reverse-map the systemd attempt ControlGroup")]
    CgroupReverseLookup(#[source] zbus::Error),
    /// The manager-bound cgroup could not be safely opened or observed.
    #[error(transparent)]
    CgroupKernel(#[from] AttemptCgroupError),
    /// The bound cgroup's effective kernel limits could not be read.
    #[error(transparent)]
    EffectiveLimits(#[from] crate::EffectiveLimitError),
    /// systemd rejected or failed the typed `RefUnit` call, so the unit's
    /// result could be collected before it is read.
    #[error("systemd rejected the attempt-unit reference")]
    UnitRef(#[source] zbus::Error),
    /// systemd rejected or failed the typed `UnrefUnit` call.
    #[error("systemd rejected the release of the attempt-unit reference")]
    UnitUnref(#[source] zbus::Error),
    /// The unit's `ActiveEnterTimestampMonotonic` is zero or unrepresentable.
    #[error("the systemd attempt unit has no activation time")]
    ActivationUnset,
    /// Qualified release requires the pinned invocation's fresh running timeout profile.
    #[error("the qualified unit's running timeout settings could not be verified")]
    RunningTimeout(#[source] SystemdUnitResultError),
    /// The unit did not supply a running and successful timeout observation.
    #[error("the qualified unit is not running with Result=success")]
    NoRunningTimeoutWitness,
    /// The manager's `InvocationID` is not exactly 16 bytes.
    #[error("systemd returned a malformed InvocationID")]
    InvocationIdMalformed,
    /// One typed systemd service property could not be read.
    #[error("failed to read systemd transient-unit property {property}")]
    PropertyReadback {
        property: &'static str,
        #[source]
        source: Box<zbus::Error>,
    },
    /// The complete typed property readback differed from the compiled request.
    #[error("systemd transient-unit requested-state verification failed")]
    Readback {
        /// Why the verifier rejected it.
        #[source]
        source: TransientUnitRequestError,
        /// The readback it rejected: RQE1 status 2 (ADR-069 R9 §4.3).
        readback: Vec<SystemdTransientUnitReadback>,
    },
}

impl SystemdTransientUnitTransportError {
    /// What a failed start observed (ADR-069 R9 §4.3 and §4.6.1).
    ///
    /// A failed start job names its result; one that systemd named outside
    /// R9's closed set names none (owner reading G1, Redmine #443 journal
    /// 22723). Every error after the job's `JobRemoved` was matched, a unit
    /// lookup, the service proxy, a property read or the verification, means
    /// the job was `done`; a rejected readback is kept. Any other error came
    /// before a result was observed.
    const fn start_failure(
        &self,
    ) -> (
        Option<StartJobResult>,
        Option<&[SystemdTransientUnitReadback]>,
    ) {
        match self {
            Self::JobFailed(failure) => (failure.start_job_result(), None),
            Self::Readback { readback, .. } => {
                (Some(StartJobResult::Done), Some(readback.as_slice()))
            }
            Self::UnitLookup(_) | Self::ServiceProxy(_) | Self::PropertyReadback { .. } => {
                (Some(StartJobResult::Done), None)
            }
            _ => (None, None),
        }
    }

    /// TME1 `launch-failure` 2 when systemd refused the unit's pin (ADR-069
    /// R9 §4.6.7).
    pub(crate) const fn unit_ref_failure(&self) -> Option<LaunchFailure> {
        match self {
            Self::UnitRef(_) => Some(LaunchFailure::UnitRefFailed),
            _ => None,
        }
    }
}

/// A generated, typed systemd Manager transport over one D-Bus connection.
///
/// Its clones share the connection and one terminal-capture turn.
#[derive(Clone)]
pub struct SystemdTransientUnitTransport {
    connection: Connection,
    // One terminal capture at a time over this connection: concurrent
    // captures of attempts that end together contend for the manager and
    // the CPU, and each must finish inside its own 1 s budget.
    #[cfg(target_os = "linux")]
    capture_turn: std::sync::Arc<tokio::sync::Semaphore>,
}

impl SystemdTransientUnitTransport {
    /// Connect to the host system bus used by the privileged provider.
    ///
    /// The resolved system-bus address must be a Unix socket. zbus's
    /// `unixexec` and `ibus` transports start a local process, which the
    /// provider never does (ADR-087 no-local-fork/exec invariant).
    ///
    /// # Errors
    /// Returns [`SystemdTransientUnitTransportError::Connect`] when the system bus is
    /// unavailable, is not a Unix socket, or rejects the connection.
    pub async fn connect_system() -> Result<Self, SystemdTransientUnitTransportError> {
        Self::connect_with(local_system_bus()).await
    }

    async fn connect_with<F>(connection: F) -> Result<Self, SystemdTransientUnitTransportError>
    where
        F: Future<Output = Result<Connection, zbus::Error>>,
    {
        let connection = connection
            .await
            .map_err(SystemdTransientUnitTransportError::Connect)?;
        Self::from_connection(connection).await
    }

    /// The retained Unix connection, for fault injection and qualification.
    #[cfg(any(
        test,
        all(
            target_os = "linux",
            feature = "test-support",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    ))]
    pub(crate) const fn connection(&self) -> &Connection {
        &self.connection
    }

    pub(crate) async fn from_connection(
        connection: Connection,
    ) -> Result<Self, SystemdTransientUnitTransportError> {
        let subscription = Self::subscribe_manager(ManagerProxy::new(&connection).await).await;
        subscription.map(|()| Self::over(connection))
    }

    /// The transport over `connection`, with its own terminal-capture turn.
    fn over(connection: Connection) -> Self {
        Self {
            connection,
            #[cfg(target_os = "linux")]
            capture_turn: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }

    /// Wait for this transport's terminal-capture turn; it is held until the
    /// returned permit is dropped. The turn is never closed, so the permit is
    /// always present.
    #[cfg(target_os = "linux")]
    pub(crate) async fn capture_turn(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        std::sync::Arc::clone(&self.capture_turn)
            .acquire_owned()
            .await
            .ok()
    }

    async fn subscribe_manager(
        proxy: Result<ManagerProxy<'_>, zbus::Error>,
    ) -> Result<(), SystemdTransientUnitTransportError> {
        let proxy = proxy.map_err(SystemdTransientUnitTransportError::Proxy)?;
        proxy
            .subscribe()
            .await
            .map_err(SystemdTransientUnitTransportError::ManagerSubscribe)?;
        Ok(())
    }

    /// Submit, await, and verify one complete compiled request.
    ///
    /// The manager signal subscription is established before submission so an
    /// immediately completed job cannot race the observer. Success proves exact
    /// requested-state readback only; it does not establish launcher readiness,
    /// release, image admission, or kernel enforcement.
    ///
    /// # Errors
    /// Returns a classified connection, submission, job-completion, typed
    /// property-readback, or requested-state verification failure.
    pub async fn start(
        &self,
        unit_name: TransientServiceUnitName,
        mut request: TransientUnitRequest,
    ) -> Result<SystemdVerifiedStart, SystemdTransientUnitTransportError> {
        // The standard descriptors move into the submission, which the
        // manager call consumes: no unit end is held after it returns.
        let properties = request.requested_properties_for_submission();
        self.start_with_prepared(unit_name, request, properties)
            .await
    }

    /// Submit and await the exact stop job for one deterministic attempt unit.
    ///
    /// A queued start job may be replaced; its cancellation cannot satisfy
    /// the returned stop-job path.
    ///
    /// The caller must bound the wait and later prove unit/cgroup absence. A
    /// completed stop job is not a terminal attempt-cleanup proof.
    ///
    /// # Errors
    /// Rejects a proxy, subscription, call, signal, identity, or job-result
    /// failure without claiming the unit was stopped.
    pub async fn stop_job(
        &self,
        unit_name: TransientServiceUnitName,
    ) -> Result<SystemdStopJobCompleted, SystemdTransientUnitTransportError> {
        stop_job_with_proxy(ManagerProxy::new(&self.connection).await, unit_name).await
    }

    /// Send SIGKILL to all processes of one deterministic attempt unit.
    ///
    /// This explicit escalation is only a command acknowledgement. The caller
    /// must separately read back cgroup emptiness and complete resource cleanup.
    ///
    /// # Errors
    /// Rejects a proxy or manager-call failure without claiming termination.
    pub async fn force_kill(
        &self,
        unit_name: TransientServiceUnitName,
    ) -> Result<(), SystemdTransientUnitTransportError> {
        force_kill_with_proxy(
            ManagerProxy::new(&self.connection).await,
            unit_name,
            KILL_ALL,
        )
        .await
    }

    /// Send SIGKILL to the main process of one attempt unit only.
    ///
    /// The stop-post helper that holds the unit for the terminal capture is its control
    /// process, never its main process, so it survives this kill.
    ///
    /// # Errors
    /// Rejects a proxy or manager-call failure without claiming termination.
    pub async fn kill_main(
        &self,
        unit_name: TransientServiceUnitName,
    ) -> Result<(), SystemdTransientUnitTransportError> {
        force_kill_with_proxy(
            ManagerProxy::new(&self.connection).await,
            unit_name,
            KILL_MAIN,
        )
        .await
    }

    /// Bind the exact verified attempt unit to its kernel cgroup before termination.
    ///
    /// This read-only operation verifies the manager-to-cgroup mapping in both
    /// directions and retains the kernel handle. It does not prove enforcement,
    /// process emptiness, or complete attempt cleanup.
    ///
    /// # Errors
    /// Rejects unavailable, substituted, changed, malformed, or unsafe unit and
    /// kernel cgroup identities.
    pub async fn bind_cgroup(
        &self,
        verified: &SystemdVerifiedStart,
    ) -> Result<BoundAttemptCgroup, SystemdTransientUnitTransportError> {
        self.bind_cgroup_with_root_result(verified, CgroupRoot::system())
            .await
    }

    async fn bind_cgroup_with_root_result(
        &self,
        verified: &SystemdVerifiedStart,
        root: Result<CgroupRoot, AttemptCgroupError>,
    ) -> Result<BoundAttemptCgroup, SystemdTransientUnitTransportError> {
        let root = root?;
        self.bind_invoked_cgroup(verified, root).await
    }

    /// Bind the verified unit's cgroup and name the invocation it was bound
    /// for: TME1 `unit` (ADR-069 R9 §4.6.3), whether or not a kernel
    /// observation follows.
    async fn bind_invoked_cgroup(
        &self,
        verified: &SystemdVerifiedStart,
        root: CgroupRoot,
    ) -> Result<BoundAttemptCgroup, SystemdTransientUnitTransportError> {
        let bound = self
            .bind_unit_cgroup(&verified.unit_name, &verified.unit_path, root)
            .await?;
        let invocation = self.read_invocation_id(&verified.unit_name).await?;
        Ok(bound.invoked(invocation))
    }

    /// Bind the cgroup of the unit `unit_name` loaded at `unit_path`, checking
    /// the manager-to-cgroup mapping in both directions around the kernel open.
    async fn bind_unit_cgroup(
        &self,
        unit_name: &TransientServiceUnitName,
        unit_path: &OwnedObjectPath,
        root: CgroupRoot,
    ) -> Result<BoundAttemptCgroup, SystemdTransientUnitTransportError> {
        let manager = ManagerProxy::new(&self.connection)
            .await
            .map_err(SystemdTransientUnitTransportError::Proxy)?;
        let current_unit = manager
            .get_unit(unit_name.as_str().to_owned())
            .await
            .map_err(SystemdTransientUnitTransportError::UnitLookup)?;
        if current_unit != *unit_path {
            return Err(SystemdTransientUnitTransportError::CgroupUnitMismatch);
        }
        let service = ServiceProxy::builder(&self.connection)
            .path(unit_path.clone())
            // The second ControlGroup read must reach systemd, not a proxy cache.
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(SystemdTransientUnitTransportError::ServiceProxy)?;
        let path = service
            .control_group()
            .await
            .map_err(SystemdTransientUnitTransportError::CgroupReadback)?;
        let reverse = manager
            .get_unit_by_control_group(path.clone())
            .await
            .map_err(SystemdTransientUnitTransportError::CgroupReverseLookup)?;
        if reverse != *unit_path {
            return Err(SystemdTransientUnitTransportError::CgroupUnitMismatch);
        }
        let bound =
            BoundAttemptCgroup::open(root, unit_name.clone(), unit_path.clone(), path.clone())?;
        let reread = service
            .control_group()
            .await
            .map_err(SystemdTransientUnitTransportError::CgroupReadback)?;
        if reread != path {
            return Err(SystemdTransientUnitTransportError::CgroupUnitMismatch);
        }
        let reverse_again = manager
            .get_unit_by_control_group(reread)
            .await
            .map_err(SystemdTransientUnitTransportError::CgroupReverseLookup)?;
        if reverse_again != *unit_path {
            return Err(SystemdTransientUnitTransportError::CgroupUnitMismatch);
        }
        let current_unit_again = manager
            .get_unit(unit_name.as_str().to_owned())
            .await
            .map_err(SystemdTransientUnitTransportError::UnitLookup)?;
        if current_unit_again != *unit_path {
            return Err(SystemdTransientUnitTransportError::CgroupUnitMismatch);
        }
        Ok(bound)
    }

    async fn start_with_prepared(
        &self,
        unit_name: TransientServiceUnitName,
        request: TransientUnitRequest,
        properties: Result<Vec<SystemdTransientUnitProperty>, zbus::Error>,
    ) -> Result<SystemdVerifiedStart, SystemdTransientUnitTransportError> {
        let properties = properties
            .map_err(SystemdTransientUnitTransportError::Serialization)?
            .into_iter()
            .map(encode_property)
            .collect::<Result<Vec<_>, _>>();
        self.start_with_encoded(unit_name, request, properties)
            .await
    }

    async fn start_with_encoded(
        &self,
        unit_name: TransientServiceUnitName,
        request: TransientUnitRequest,
        properties: Result<Vec<(String, OwnedVariant)>, SystemdTransientUnitTransportError>,
    ) -> Result<SystemdVerifiedStart, SystemdTransientUnitTransportError> {
        let properties = properties?;
        let proxy = ManagerProxy::new(&self.connection).await;
        submit_and_verify(proxy, properties, unit_name, &request, &self.connection).await
    }
}

#[cfg(target_os = "linux")]
impl SystemdTransientUnitTransport {
    async fn unit_path_of(
        &self,
        unit_name: &TransientServiceUnitName,
    ) -> Result<OwnedObjectPath, SystemdTransientUnitTransportError> {
        let manager = ManagerProxy::new(&self.connection)
            .await
            .map_err(SystemdTransientUnitTransportError::Proxy)?;
        let looked_up = manager.get_unit(unit_name.as_str().to_owned()).await;
        looked_up.map_err(SystemdTransientUnitTransportError::UnitLookup)
    }

    /// A proxy for the unit that never serves a cached property, so every read
    /// reaches systemd.
    async fn uncached<P>(
        &self,
        unit_name: &TransientServiceUnitName,
    ) -> Result<P, SystemdTransientUnitTransportError>
    where
        P: zbus::proxy::ProxyImpl<'static> + zbus::proxy::Defaults + From<zbus::Proxy<'static>>,
    {
        let path = self.unit_path_of(unit_name).await?;
        P::builder(&self.connection)
            .path(path)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(SystemdTransientUnitTransportError::ServiceProxy)
    }

    /// The unit's current `MainPID`, read fresh from the manager.
    async fn read_main_pid(
        &self,
        unit_name: &TransientServiceUnitName,
    ) -> Result<u32, SystemdTransientUnitTransportError> {
        let service: ServiceProxy<'_> = self.uncached(unit_name).await?;
        let main_pid = service.main_pid().await;
        main_pid.map_err(
            |source| SystemdTransientUnitTransportError::PropertyReadback {
                property: "MainPID",
                source: Box::new(source),
            },
        )
    }

    /// The unit's current `InvocationID`, read fresh from the manager.
    async fn read_invocation_id(
        &self,
        unit_name: &TransientServiceUnitName,
    ) -> Result<[u8; 16], SystemdTransientUnitTransportError> {
        let unit: UnitProxy<'_> = self.uncached(unit_name).await?;
        let invocation_id = unit.invocation_id().await;
        let raw = invocation_id.map_err(|source| {
            SystemdTransientUnitTransportError::PropertyReadback {
                property: "InvocationID",
                source: Box::new(source),
            }
        })?;
        <[u8; 16]>::try_from(raw.as_slice())
            .map_err(|_| SystemdTransientUnitTransportError::InvocationIdMalformed)
    }
}

#[cfg(target_os = "linux")]
impl crate::UnitIdentitySource for SystemdTransientUnitTransport {
    type Error = SystemdTransientUnitTransportError;

    fn main_pid(
        &self,
        unit_name: &TransientServiceUnitName,
    ) -> impl Future<Output = Result<u32, SystemdTransientUnitTransportError>> + Send {
        self.read_main_pid(unit_name)
    }

    fn invocation_id(
        &self,
        unit_name: &TransientServiceUnitName,
    ) -> impl Future<Output = Result<[u8; 16], SystemdTransientUnitTransportError>> + Send {
        self.read_invocation_id(unit_name)
    }
}

#[cfg(target_os = "linux")]
impl crate::UnitKiller for SystemdTransientUnitTransport {
    async fn kill(self, unit_name: TransientServiceUnitName) {
        self.force_kill(unit_name.clone()).await.ok();
        self.stop_job(unit_name).await.ok();
    }
}

#[cfg(target_os = "linux")]
impl crate::UnitHost for SystemdTransientUnitTransport {
    type Started = SystemdVerifiedStart;
    type Cgroup = BoundAttemptCgroup;
    type Error = SystemdTransientUnitTransportError;
    type Killer = Self;
    type Evidence = crate::ReleaseResources;

    fn killer(&self) -> Self {
        self.clone()
    }

    fn start_failure(error: &SystemdTransientUnitTransportError) -> crate::StartFailure {
        let (job, readback) = error.start_failure();
        crate::StartFailure {
            job,
            readback: readback.map(<[SystemdTransientUnitReadback]>::to_vec),
        }
    }

    fn start(
        &self,
        unit_name: TransientServiceUnitName,
        request: TransientUnitRequest,
    ) -> impl Future<Output = Result<SystemdVerifiedStart, SystemdTransientUnitTransportError>> + Send
    {
        Self::start(self, unit_name, request)
    }

    fn bind_cgroup(
        &self,
        started: &SystemdVerifiedStart,
    ) -> impl Future<Output = Result<BoundAttemptCgroup, SystemdTransientUnitTransportError>> + Send
    {
        self.pinned(started.unit_name(), Self::bind_cgroup(self, started))
    }

    fn release_evidence(
        &self,
        started: &SystemdVerifiedStart,
        cgroup: &BoundAttemptCgroup,
    ) -> impl Future<
        Output = Result<(u64, crate::ReleaseResources), SystemdTransientUnitTransportError>,
    > + Send {
        self.release_resources(started, cgroup)
    }

    fn evidence_timed(evidence: &crate::ReleaseResources) -> bool {
        evidence.baseline().observed_at_ns().is_some()
    }

    async fn stop(
        &self,
        unit_name: TransientServiceUnitName,
    ) -> Result<(), SystemdTransientUnitTransportError> {
        ManagerProxy::new(&self.connection)
            .map_err(SystemdTransientUnitTransportError::Proxy)
            .and_then(|proxy| async move { submit_stop_job(&proxy, unit_name.as_str()).await })
            .await
            .map(drop)
    }

    fn kill(
        &self,
        unit_name: TransientServiceUnitName,
    ) -> impl Future<Output = Result<(), SystemdTransientUnitTransportError>> + Send {
        Self::force_kill(self, unit_name)
    }

    fn kill_main(
        &self,
        unit_name: TransientServiceUnitName,
    ) -> impl Future<Output = Result<(), SystemdTransientUnitTransportError>> + Send {
        Self::kill_main(self, unit_name)
    }

    fn control_pid(
        &self,
        unit_name: &TransientServiceUnitName,
    ) -> impl Future<Output = Option<std::num::NonZeroU32>> + Send {
        Self::control_pid(self, unit_name)
    }
}

async fn stop_job_with_proxy(
    proxy: Result<ManagerProxy<'_>, zbus::Error>,
    unit_name: TransientServiceUnitName,
) -> Result<SystemdStopJobCompleted, SystemdTransientUnitTransportError> {
    let proxy = proxy.map_err(SystemdTransientUnitTransportError::Proxy)?;
    let completions = proxy.receive_job_removed().await;
    let result = stop_job_with_completions(&proxy, completions, unit_name).await;
    result
}

async fn stop_job_with_completions(
    proxy: &ManagerProxy<'_>,
    completions: Result<JobRemovedStream, zbus::Error>,
    unit_name: TransientServiceUnitName,
) -> Result<SystemdStopJobCompleted, SystemdTransientUnitTransportError> {
    let completions =
        completions.map_err(SystemdTransientUnitTransportError::JobSignalSubscribe)?;
    let mut completions = completions.map(|completion| decode_job_completion(completion.args()));
    let result = stop_job_with_stream(proxy, &mut completions, unit_name).await;
    result
}

async fn stop_job_with_stream<S>(
    proxy: &ManagerProxy<'_>,
    completions: &mut S,
    unit_name: TransientServiceUnitName,
) -> Result<SystemdStopJobCompleted, SystemdTransientUnitTransportError>
where
    S: Stream<Item = Result<SystemdJobCompletion, SystemdTransientUnitTransportError>> + Unpin,
{
    let name = unit_name.as_str().to_owned();
    let job = submit_stop_job(proxy, &name).await?;
    await_job_completion(completions, job.as_str(), name).await?;
    Ok(SystemdStopJobCompleted { unit_name, job })
}

async fn submit_stop_job(
    proxy: &ManagerProxy<'_>,
    name: &str,
) -> Result<OwnedObjectPath, SystemdTransientUnitTransportError> {
    proxy
        .stop_unit(name.to_owned(), STOP_JOB_MODE.to_owned())
        .await
        .map_err(SystemdTransientUnitTransportError::StopCall)
}

async fn force_kill_with_proxy(
    proxy: Result<ManagerProxy<'_>, zbus::Error>,
    unit_name: TransientServiceUnitName,
    whom: &str,
) -> Result<(), SystemdTransientUnitTransportError> {
    let proxy = proxy.map_err(SystemdTransientUnitTransportError::Proxy)?;
    let result = proxy
        .kill_unit(unit_name.as_str().to_owned(), whom.to_owned(), SIGKILL)
        .await
        .map_err(SystemdTransientUnitTransportError::KillCall);
    result
}

async fn submit_and_verify(
    proxy: Result<ManagerProxy<'_>, zbus::Error>,
    properties: Vec<(String, OwnedVariant)>,
    unit_name: TransientServiceUnitName,
    request: &TransientUnitRequest,
    connection: &Connection,
) -> Result<SystemdVerifiedStart, SystemdTransientUnitTransportError> {
    let proxy = match proxy {
        Ok(proxy) => proxy,
        Err(error) => return Err(SystemdTransientUnitTransportError::Proxy(error)),
    };
    let completions = proxy.receive_job_removed().await;
    let result = submit_with_completions(
        &proxy,
        completions,
        properties,
        unit_name,
        request,
        connection,
    )
    .await;
    result
}

async fn submit_with_completions(
    proxy: &ManagerProxy<'_>,
    completions: Result<JobRemovedStream, zbus::Error>,
    properties: Vec<(String, OwnedVariant)>,
    unit_name: TransientServiceUnitName,
    request: &TransientUnitRequest,
    connection: &Connection,
) -> Result<SystemdVerifiedStart, SystemdTransientUnitTransportError> {
    let completions =
        completions.map_err(SystemdTransientUnitTransportError::JobSignalSubscribe)?;
    let mut completions = completions.map(|completion| decode_job_completion(completion.args()));
    let submitted_name = unit_name.0.clone();
    let job_path = match proxy
        .start_transient_unit(
            submitted_name.clone(),
            START_JOB_MODE.to_owned(),
            properties,
            Vec::new(),
        )
        .await
    {
        Ok(job_path) => job_path,
        Err(error) => return Err(classify_call_error(error)),
    };
    let job = SystemdStartJob(job_path);
    await_job_completion(&mut completions, job.as_str(), submitted_name.clone()).await?;
    let unit_path = proxy
        .get_unit(submitted_name)
        .await
        .map_err(SystemdTransientUnitTransportError::UnitLookup)?;
    let service = ServiceProxy::builder(connection)
        .path(unit_path.clone())
        .build()
        .await;
    let result = verify_service(service, unit_name, job, unit_path, request).await;
    result
}

async fn verify_service(
    service: Result<ServiceProxy<'_>, zbus::Error>,
    unit_name: TransientServiceUnitName,
    job: SystemdStartJob,
    unit_path: OwnedObjectPath,
    request: &TransientUnitRequest,
) -> Result<SystemdVerifiedStart, SystemdTransientUnitTransportError> {
    let service = service.map_err(SystemdTransientUnitTransportError::ServiceProxy)?;
    let requested_readback = read_requested_properties(&service, request).await?;
    if let Err(source) = request.verify_readback(&requested_readback) {
        return Err(SystemdTransientUnitTransportError::Readback {
            source,
            readback: requested_readback,
        });
    }
    let root_image_policy = service.root_image_policy().await.map_err(|source| {
        SystemdTransientUnitTransportError::PropertyReadback {
            property: SystemdManagerReadbackOnlyProperty::RootImagePolicy.name(),
            source: Box::new(source),
        }
    })?;
    Ok(SystemdVerifiedStart {
        unit_name,
        job,
        unit_path,
        requested_readback,
        manager_readback: SystemdManagerReadback::new(
            SystemdManagerReadbackOnlyProperty::RootImagePolicy,
            root_image_policy,
        ),
        requested: request.requested_configuration(),
        profile: request.profile(),
    })
}

async fn read_requested_properties(
    service: &ServiceProxy<'_>,
    request: &TransientUnitRequest,
) -> Result<Vec<SystemdTransientUnitReadback>, SystemdTransientUnitTransportError> {
    let mut readback = Vec::with_capacity(request.requested_properties().len());
    for property in request.requested_properties() {
        let kind = property.kind();
        let value = read_property(service, kind).await.map_err(|source| {
            SystemdTransientUnitTransportError::PropertyReadback {
                property: kind.name(),
                source: Box::new(source),
            }
        })?;
        readback.push(SystemdTransientUnitReadback::new(property.name(), value));
    }
    Ok(readback)
}

async fn read_property(
    service: &ServiceProxy<'_>,
    kind: SystemdTransientUnitPropertyKind,
) -> Result<SystemdTransientUnitReadbackValue, zbus::Error> {
    match kind {
        SystemdTransientUnitPropertyKind::Hardening(property) => read_hardening(service, property)
            .await
            .map(SystemdTransientUnitReadbackValue::Static),
        SystemdTransientUnitPropertyKind::Dynamic(property) => {
            read_dynamic_property(service, property).await
        }
    }
}

async fn read_dynamic_property(
    service: &ServiceProxy<'_>,
    kind: SystemdDynamicPropertyKind,
) -> Result<SystemdTransientUnitReadbackValue, zbus::Error> {
    match kind {
        SystemdDynamicPropertyKind::RootDirectory => service
            .root_directory()
            .await
            .map(SystemdTransientUnitReadbackValue::String),
        SystemdDynamicPropertyKind::BindReadOnlyPaths => service
            .bind_read_only_paths()
            .await
            .map(SystemdTransientUnitReadbackValue::BindReadOnlyPaths),
        SystemdDynamicPropertyKind::SystemCallFilter => service
            .system_call_filter()
            .await
            .map(SystemdTransientUnitReadbackValue::BoolStringArray),
        SystemdDynamicPropertyKind::RestrictAddressFamilies => service
            .restrict_address_families()
            .await
            .map(SystemdTransientUnitReadbackValue::BoolStringArray),
        SystemdDynamicPropertyKind::OperatingLimit(property) => {
            read_operating_limit(service, property)
                .await
                .map(SystemdTransientUnitReadbackValue::U64)
        }
        tail => read_tail_property(service, tail).await,
    }
}

/// The manager's `a(sasbttttuii)` command record.
type ExecCommandReadback = (String, Vec<String>, bool, u64, u64, u64, u64, u32, i32, i32);

/// The path, argument vector and ignore-failure flag of each command; the
/// manager's timestamps, PID and status fields are not part of the request.
fn requested_commands(commands: Vec<ExecCommandReadback>) -> Vec<(String, Vec<String>, bool)> {
    commands
        .into_iter()
        .map(|(path, arguments, ignore_failure, ..)| (path, arguments, ignore_failure))
        .collect()
}

/// The last dynamic kinds.
async fn read_tail_property(
    service: &ServiceProxy<'_>,
    kind: SystemdDynamicPropertyKind,
) -> Result<SystemdTransientUnitReadbackValue, zbus::Error> {
    match kind {
        SystemdDynamicPropertyKind::FileDescriptorStoreMax => service
            .file_descriptor_store_max()
            .await
            .map(SystemdTransientUnitReadbackValue::U32),
        SystemdDynamicPropertyKind::ExtraFileDescriptors => service
            .extra_file_descriptor_names()
            .await
            .map(SystemdTransientUnitReadbackValue::StringArray),
        SystemdDynamicPropertyKind::TemporaryFileSystem => service
            .temporary_file_system()
            .await
            .map(SystemdTransientUnitReadbackValue::TemporaryFileSystem),
        last => read_last_property(service, last).await,
    }
}

/// The start commands, then the stop timeout and the standard descriptors.
async fn read_last_property(
    service: &ServiceProxy<'_>,
    kind: SystemdDynamicPropertyKind,
) -> Result<SystemdTransientUnitReadbackValue, zbus::Error> {
    match kind {
        SystemdDynamicPropertyKind::ExecStart => service.exec_start().await.map(|commands| {
            SystemdTransientUnitReadbackValue::ExecCommands(requested_commands(commands))
        }),
        SystemdDynamicPropertyKind::ExecStopPost => {
            service.exec_stop_post().await.map(|commands| {
                SystemdTransientUnitReadbackValue::ExecCommands(requested_commands(commands))
            })
        }
        later => read_final_property(service, later).await,
    }
}

/// The stop timeout and the standard descriptors; `StandardErrorFileDescriptor` is the final
/// kind.
async fn read_final_property(
    service: &ServiceProxy<'_>,
    kind: SystemdDynamicPropertyKind,
) -> Result<SystemdTransientUnitReadbackValue, zbus::Error> {
    match kind {
        SystemdDynamicPropertyKind::TimeoutStopUSec => service
            .timeout_stop_u_sec()
            .await
            .map(SystemdTransientUnitReadbackValue::U64),
        SystemdDynamicPropertyKind::StandardInputFileDescriptor => service
            .standard_input_file_descriptor_name()
            .await
            .map(SystemdTransientUnitReadbackValue::String),
        SystemdDynamicPropertyKind::StandardOutputFileDescriptor => service
            .standard_output_file_descriptor_name()
            .await
            .map(SystemdTransientUnitReadbackValue::String),
        _ => service
            .standard_error_file_descriptor_name()
            .await
            .map(SystemdTransientUnitReadbackValue::String),
    }
}

async fn read_operating_limit(
    service: &ServiceProxy<'_>,
    property: SystemdOperatingLimitProperty,
) -> Result<u64, zbus::Error> {
    match property {
        SystemdOperatingLimitProperty::MemoryMax => service.memory_max().await,
        SystemdOperatingLimitProperty::MemorySwapMax => service.memory_swap_max().await,
        SystemdOperatingLimitProperty::TasksMax => service.tasks_max().await,
        SystemdOperatingLimitProperty::CpuQuotaPerSecUSec => {
            service.cpu_quota_per_sec_u_sec().await
        }
        SystemdOperatingLimitProperty::RuntimeMaxUSec => service.runtime_max_u_sec().await,
        SystemdOperatingLimitProperty::LimitNofile => service.limit_nofile().await,
        SystemdOperatingLimitProperty::LimitFsize => service.limit_fsize().await,
    }
}

async fn read_hardening(
    service: &ServiceProxy<'_>,
    property: SystemdHardeningProperty,
) -> Result<SystemdHardeningReadbackValue, zbus::Error> {
    match property {
        SystemdHardeningProperty::TypeExec => service.type_property().await.map(string_readback),
        SystemdHardeningProperty::DynamicUser => service.dynamic_user().await.map(bool_readback),
        SystemdHardeningProperty::NoNewPrivileges => {
            service.no_new_privileges().await.map(bool_readback)
        }
        SystemdHardeningProperty::PrivateDevices => {
            service.private_devices().await.map(bool_readback)
        }
        SystemdHardeningProperty::PrivateIpc => service.private_ipc().await.map(bool_readback),
        SystemdHardeningProperty::PrivateMounts => {
            service.private_mounts().await.map(bool_readback)
        }
        SystemdHardeningProperty::PrivateNetwork => {
            service.private_network().await.map(bool_readback)
        }
        SystemdHardeningProperty::PrivatePids => service.private_pi_ds().await.map(string_readback),
        SystemdHardeningProperty::PrivateUsersEx => {
            service.private_users_ex().await.map(string_readback)
        }
        SystemdHardeningProperty::CapabilityBoundingSet => {
            service.capability_bounding_set().await.map(u64_readback)
        }
        SystemdHardeningProperty::AmbientCapabilities => {
            service.ambient_capabilities().await.map(u64_readback)
        }
        SystemdHardeningProperty::ProtectSystem => {
            service.protect_system().await.map(string_readback)
        }
        SystemdHardeningProperty::ProtectHome => service.protect_home().await.map(string_readback),
        SystemdHardeningProperty::ProtectControlGroupsEx => service
            .protect_control_groups_ex()
            .await
            .map(string_readback),
        SystemdHardeningProperty::ProtectKernelTunables => {
            service.protect_kernel_tunables().await.map(bool_readback)
        }
        SystemdHardeningProperty::ProtectKernelModules => {
            service.protect_kernel_modules().await.map(bool_readback)
        }
        SystemdHardeningProperty::ProtectKernelLogs => {
            service.protect_kernel_logs().await.map(bool_readback)
        }
        SystemdHardeningProperty::ProtectClock => service.protect_clock().await.map(bool_readback),
        SystemdHardeningProperty::ProtectHostname => {
            service.protect_hostname().await.map(bool_readback)
        }
        SystemdHardeningProperty::ProtectProc => service.protect_proc().await.map(string_readback),
        SystemdHardeningProperty::ProcSubset => service.proc_subset().await.map(string_readback),
        SystemdHardeningProperty::RestrictNamespaces => {
            service.restrict_namespaces().await.map(u64_readback)
        }
        SystemdHardeningProperty::RestrictSuidSgid => {
            service.restrict_suidsgid().await.map(bool_readback)
        }
        SystemdHardeningProperty::RestrictRealtime => {
            service.restrict_realtime().await.map(bool_readback)
        }
        SystemdHardeningProperty::LockPersonality => {
            service.lock_personality().await.map(bool_readback)
        }
        SystemdHardeningProperty::SystemCallArchitectures
        | SystemdHardeningProperty::SystemCallErrorNumber
        | SystemdHardeningProperty::UMask
        | SystemdHardeningProperty::KillMode
        | SystemdHardeningProperty::KillSignal
        | SystemdHardeningProperty::SendSigKill
        | SystemdHardeningProperty::StandardInput
        | SystemdHardeningProperty::StandardOutput
        | SystemdHardeningProperty::StandardError => read_tail_hardening(service, property).await,
    }
}

/// The system-call, `UMask`, kill and standard-stream properties.
async fn read_tail_hardening(
    service: &ServiceProxy<'_>,
    property: SystemdHardeningProperty,
) -> Result<SystemdHardeningReadbackValue, zbus::Error> {
    match property {
        SystemdHardeningProperty::SystemCallArchitectures => service
            .system_call_architectures()
            .await
            .map(SystemdHardeningReadbackValue::StringArray),
        SystemdHardeningProperty::SystemCallErrorNumber => service
            .system_call_error_number()
            .await
            .map(SystemdHardeningReadbackValue::I32),
        SystemdHardeningProperty::UMask => service.u_mask().await.map(u32_readback),
        SystemdHardeningProperty::KillSignal => service
            .kill_signal()
            .await
            .map(SystemdHardeningReadbackValue::I32),
        _ => read_kill_and_stdio(service, property).await,
    }
}

/// The kill and standard-stream properties; `StandardError` is the last.
async fn read_kill_and_stdio(
    service: &ServiceProxy<'_>,
    property: SystemdHardeningProperty,
) -> Result<SystemdHardeningReadbackValue, zbus::Error> {
    match property {
        SystemdHardeningProperty::KillMode => service.kill_mode().await.map(string_readback),
        SystemdHardeningProperty::SendSigKill => service.send_sigkill().await.map(bool_readback),
        SystemdHardeningProperty::StandardInput => {
            service.standard_input().await.map(string_readback)
        }
        SystemdHardeningProperty::StandardOutput => {
            service.standard_output().await.map(string_readback)
        }
        _ => service.standard_error().await.map(string_readback),
    }
}

const fn bool_readback(value: bool) -> SystemdHardeningReadbackValue {
    SystemdHardeningReadbackValue::Bool(value)
}

const fn string_readback(value: String) -> SystemdHardeningReadbackValue {
    SystemdHardeningReadbackValue::String(value)
}

const fn u64_readback(value: u64) -> SystemdHardeningReadbackValue {
    SystemdHardeningReadbackValue::U64(value)
}

const fn u32_readback(value: u32) -> SystemdHardeningReadbackValue {
    SystemdHardeningReadbackValue::U32(value)
}

fn encode_property(
    property: SystemdTransientUnitProperty,
) -> Result<(String, OwnedVariant), SystemdTransientUnitTransportError> {
    let (name, value) = property.into_parts();
    encode_property_with(name, value, OwnedVariant::try_from)
}

fn encode_property_with<O>(
    name: &'static str,
    value: SystemdTransientUnitValue,
    owned_value: O,
) -> Result<(String, OwnedVariant), SystemdTransientUnitTransportError>
where
    O: FnOnce(Variant<'static>) -> Result<OwnedVariant, zbus::Error>,
{
    value
        .into_dbus_value()
        .and_then(owned_value)
        .map(|value| (name.to_owned(), value))
        .map_err(SystemdTransientUnitTransportError::Serialization)
}

const fn classify_call_error(error: zbus::Error) -> SystemdTransientUnitTransportError {
    match error {
        zbus::Error::IncorrectType
        | zbus::Error::Utf8(_)
        | zbus::Error::PaddingNot0(_)
        | zbus::Error::UnknownFd
        | zbus::Error::SignatureMismatch(_, _)
        | zbus::Error::OutOfBounds
        | zbus::Error::MaxDepthExceeded(_)
        | zbus::Error::SignatureParse(_)
        | zbus::Error::EmptyStructure
        | zbus::Error::InvalidObjectPath => {
            SystemdTransientUnitTransportError::Serialization(error)
        }
        error => SystemdTransientUnitTransportError::ManagerCall(error),
    }
}

impl SystemdTransientUnitValue {
    /// The D-Bus value; a standard descriptor already submitted has none.
    fn into_dbus_value(self) -> Result<Variant<'static>, zbus::Error> {
        Ok(match self {
            Self::Static(value) => static_dbus_value(value),
            Self::RootDirectory(value) => Variant::from(value),
            Self::BindReadOnlyPaths(value) => Variant::from(value),
            Self::SystemCallFilter(value) | Self::RestrictAddressFamilies(value) => {
                Variant::from(value)
            }
            Self::Numeric(value) => numeric_dbus_value(value),
            Self::ExtraFileDescriptors(_) | Self::StandardDescriptor(_) => {
                return self.descriptor_dbus_value()
            }
            Self::TemporaryFileSystem(value) => Variant::from(value),
            Self::ExecCommands(value) => Variant::from(value),
        })
    }

    /// The D-Bus value of a descriptor-carrying kind; a standard descriptor
    /// already submitted has none.
    fn descriptor_dbus_value(self) -> Result<Variant<'static>, zbus::Error> {
        match self {
            Self::ExtraFileDescriptors(value) => Ok(extra_file_descriptors_value(value)),
            Self::StandardDescriptor(Some(descriptor)) => Ok(Variant::from(Fd::from(descriptor))),
            _ => Err(zbus::Error::IncorrectType),
        }
    }
}

fn static_dbus_value(value: SystemdHardeningValue) -> Variant<'static> {
    match value {
        SystemdHardeningValue::Bool(value) => Variant::from(value),
        SystemdHardeningValue::String(value) => Variant::from(value.to_owned()),
        SystemdHardeningValue::StringArray(value) => {
            Variant::from(value.iter().map(ToString::to_string).collect::<Vec<_>>())
        }
        integer => integer_dbus_value(integer),
    }
}

fn integer_dbus_value(value: SystemdHardeningValue) -> Variant<'static> {
    match value {
        SystemdHardeningValue::U64(value) => Variant::from(value),
        SystemdHardeningValue::U32(value) => Variant::from(value),
        SystemdHardeningValue::I32(value) => Variant::from(value),
        other => static_dbus_value(other),
    }
}

fn numeric_dbus_value(value: crate::SystemdTransientUnitNumericValue) -> Variant<'static> {
    match value {
        crate::SystemdTransientUnitNumericValue::U64(value) => Variant::from(value),
        crate::SystemdTransientUnitNumericValue::FileDescriptorStoreMax(value) => {
            Variant::from(value)
        }
    }
}

fn extra_file_descriptors_value(descriptors: Vec<(OwnedFd, String)>) -> Variant<'static> {
    let descriptors = descriptors
        .into_iter()
        .map(|(descriptor, name)| (Fd::from(descriptor), name))
        .collect::<Vec<_>>();
    Variant::from(descriptors)
}

async fn local_system_bus() -> zbus::Result<Connection> {
    match Address::system()
        .and_then(unix_socket)
        .map(zbus::connection::Builder::address)
    {
        Ok(builder) => builder.build().await,
        Err(error) => Err(error),
    }
}

fn unix_socket(address: Address) -> zbus::Result<Address> {
    if matches!(address.transport(), Transport::Unix(_)) {
        Ok(address)
    } else {
        Err(zbus::Error::Address(
            "the system bus address must be a Unix socket".to_owned(),
        ))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

#[cfg(test)]
pub use test_support::peer_connections;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod test_support {
    use zbus::{
        connection::{socket::channel::Channel, Builder},
        Connection, Guid,
    };

    /// Connect authenticated peers after registering the fixture's interfaces.
    ///
    /// # Errors
    /// Returns a connection setup failure.
    pub async fn peer_connections(
        configure_server: impl FnOnce(Builder<'static>) -> Builder<'static>,
    ) -> zbus::Result<(Connection, Connection)> {
        let guid = Guid::generate();
        let (server_socket, client_socket) = Channel::pair();
        let server =
            configure_server(Builder::authenticated_socket(server_socket, guid.clone()).p2p())
                .build();
        let client = Builder::authenticated_socket(client_socket, guid)
            .p2p()
            .build();
        let (server, client) = tokio::join!(server, client);
        let server = server?;
        let client = client?;
        Ok((server, client))
    }
}
