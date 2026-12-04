//! Typed dynamic systemd transient-unit launch properties.

use std::time::Duration;

use pos_reference::sandbox_provider_protocol::{
    AttemptEvidenceProfile, LaunchParameters, SandboxLimit, SandboxProviderProtocolError,
    STOP_TIMEOUT_NS,
};
use zbus::{Fd, OwnedFd};

use crate::{
    SystemCallFilter, SystemdDynamicPropertyKind, SystemdHardeningProperty,
    SystemdHardeningReadbackValue, SystemdHardeningValue, SystemdOperatingLimitProperty,
    SystemdTransientUnitPropertyAccess, SystemdTransientUnitPropertyKind, TransientUnitHardening,
};

#[cfg(test)]
const MAX_PROVIDER_PATH_BYTES: usize = 4096;
const LAUNCHER_DESTINATION: &str = "/.pigloros/release-launcher";
const RELEASE_DESCRIPTOR_NAME: &str = "piglor-release-v1";
const HOST_SERVICE_DESCRIPTOR_NAME: &str = "piglor-host-service-v1";
const ELM1_LIMIT_COUNT: usize = 17;
/// The one launcher-mode argument (`crate::launcher::LAUNCH_BARRIER_MODE`).
const LAUNCH_BARRIER_ARGUMENT: &str = "launch-barrier";
/// The stop-post helper argument (`crate::launcher::TERMINAL_HOLD_MODE`).
const TERMINAL_HOLD_ARGUMENT: &str = "terminal-hold";
const TERMINAL_HOLD_STOP_TIMEOUT_USEC: u64 = STOP_TIMEOUT_NS / 1_000;
/// ELM1 limit 9 (`WorkBytes`) sizes the one optional writable mount.
const WORK_BYTES_LIMIT_ID: usize = 9;
/// The sole writable mount point (ADR-069 section 6).
const WORK_MOUNT_PATH: &str = "/work";

/// The systemd-owned portion of one complete, already authorized ELM1 limit set.
///
/// This validates representation and preserves exact requested values; it does
/// not authenticate ELM1, grant admission, or prove kernel enforcement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemdServiceLimits {
    requested: [u64; 7],
    work_bytes: u64,
}

/// Failure to represent the exact ELM1 service limits on pinned systemd.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SystemdServiceLimitsError {
    /// ELM1 must contain exactly one record for every ID 0 through 16 in order.
    #[error("effective limits are not the complete ordered ELM1 set")]
    InvalidEffectiveLimits,
    /// The specified exact capacity would be rejected, interpreted as
    /// infinity, or stored by systemd as a looser kernel value.
    #[error("ELM1 limit ID {0} cannot be enforced exactly by systemd")]
    UnenforceableLimit(u8),
    /// The watchdog milliseconds cannot be represented as systemd microseconds.
    #[error("ELM1 watchdog milliseconds overflow systemd microseconds")]
    WatchdogOverflow,
}

/// Whether systemd cannot enforce `value` exactly for ELM1 limit `id`.
///
/// `u64::MAX` is infinity for the service limits and an unbounded mount for
/// `WorkBytes`; zero is infinity for the limits that read it that way.
const fn is_unenforceable(id: usize, value: u64) -> bool {
    (value == u64::MAX && (id < 7 || id == WORK_BYTES_LIMIT_ID))
        || (value == 0 && matches!(id, 0 | 2 | 3 | 4))
}

/// ELM1 limit 3 (`CpuQuotaPerMillion`), sent as systemd `CPUQuotaPerSecUSec`.
const CPU_QUOTA_LIMIT_ID: usize = 3;

/// Whether systemd v260 would write a larger `cpu.max` quota than `per_million`.
///
/// systemd keeps the 100 ms period for shares of at least 1% and otherwise
/// stretches it to `1 s / share`, at most 1 s. It then writes the share of
/// that period, rounded down, but never less than the kernel's 1 ms minimum.
/// Below 0.1% the minimum always applies. Between 0.1% and 1% the stored
/// quota stays exact only when the share divides 10^9 microseconds; any
/// other share would be raised to 1 ms and enforced more loosely.
const fn is_below_systemd_cpu_minimum(per_million: u64) -> bool {
    // 10_000 itself divides 10^9, so the band ends at 9_999 inclusive.
    per_million < 1_000 || (per_million <= 9_999 && !1_000_000_000_u64.is_multiple_of(per_million))
}

/// Whether systemd cannot store `value` for ELM1 limit `id` exactly.
const fn is_unrepresentable(id: usize, value: u64) -> bool {
    is_unenforceable(id, value) || (id == CPU_QUOTA_LIMIT_ID && is_below_systemd_cpu_minimum(value))
}

impl SystemdServiceLimits {
    /// Compile exact systemd values from one complete, already authorized ELM1.
    ///
    /// The caller must obtain these records from the authenticated provider
    /// admission boundary. This method only checks shape and representability.
    ///
    /// # Errors
    /// Rejects missing, duplicate, unordered, or unknown IDs, values that
    /// systemd rejects or treats as infinity, CPU shares whose stored quota
    /// systemd would raise, and watchdog conversion overflow.
    pub fn from_effective_limits(
        limits: &[SandboxLimit],
    ) -> Result<Self, SystemdServiceLimitsError> {
        if limits.len() != ELM1_LIMIT_COUNT
            || limits
                .iter()
                .enumerate()
                .any(|(id, limit)| usize::from(limit.limit_id) != id)
        {
            return Err(SystemdServiceLimitsError::InvalidEffectiveLimits);
        }
        let mut requested = [0; 7];
        let work_bytes = limits[WORK_BYTES_LIMIT_ID].value;
        for (id, limit) in limits.iter().enumerate() {
            if is_unrepresentable(id, limit.value) {
                return Err(SystemdServiceLimitsError::UnenforceableLimit(
                    limit.limit_id,
                ));
            }
            if let Some(slot) = requested.get_mut(id) {
                *slot = limit.value;
            }
        }
        requested[4] = requested[4]
            .checked_mul(1_000)
            .ok_or(SystemdServiceLimitsError::WatchdogOverflow)?;
        Ok(Self {
            requested,
            work_bytes,
        })
    }

    /// The requested `TemporaryFileSystem` entries: the `/work` tmpfs sized by
    /// ELM1 `WorkBytes`, or none when that ceiling is zero.
    ///
    /// A zero ceiling is a literal zero-capacity limit, and tmpfs reads
    /// `size=0` as unbounded, so no writable mount is requested at all.
    fn temporary_file_systems(&self) -> Vec<(String, String)> {
        if self.work_bytes == 0 {
            Vec::new()
        } else {
            vec![(
                WORK_MOUNT_PATH.to_owned(),
                format!("size={},nosuid,nodev,noexec", self.work_bytes),
            )]
        }
    }

    pub(crate) const fn value(&self, property: SystemdOperatingLimitProperty) -> u64 {
        self.requested[property.index()]
    }

    /// The requested ELM1 `WorkBytes` ceiling for the `/work` tmpfs.
    pub(crate) const fn work_bytes(&self) -> u64 {
        self.work_bytes
    }

    /// The attempt watchdog: ELM1 `WatchdogMilliseconds`, the same ceiling
    /// systemd enforces as `RuntimeMaxUSec`.
    pub(crate) const fn watchdog(&self) -> Duration {
        Duration::from_micros(self.requested[SystemdOperatingLimitProperty::RuntimeMaxUSec.index()])
    }
}

/// A bounded provider-owned path to the activated admitted SIM1 root beneath `/run`.
///
/// It has no public constructor: a [`crate::VerifiedRootMount`] supplies the
/// only one, after kernel readback and re-admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivatedRootDirectory(String);

impl ActivatedRootDirectory {
    /// Validate one activated-root path representation, for tests only.
    ///
    /// Production roots come solely from [`crate::VerifiedRootMount`] (owner
    /// decision Q9.4), so this constructor does not exist in a build.
    ///
    /// # Errors
    /// Rejects paths outside `/run`, paths with traversal or empty components,
    /// embedded NUL bytes, and paths larger than the Linux path bound.
    #[cfg(test)]
    pub(crate) fn new(path: impl Into<String>) -> Result<Self, TransientUnitRequestError> {
        let path = path.into();
        if is_normalized_absolute_path(&path) && path.starts_with("/run/") {
            Ok(Self(path))
        } else {
            Err(TransientUnitRequestError::InvalidRootDirectory)
        }
    }

    /// The fixed attempt root `/run/pigloros/sandbox/attempts/<component>/root`.
    ///
    /// `component` is the validated 32-hex attempt component of a
    /// [`crate::TransientServiceUnitName`], so the path is always valid.
    #[cfg(target_os = "linux")]
    pub(crate) fn for_attempt(component: &str) -> Self {
        Self(Self::path_for_attempt(component))
    }

    /// Canonical text for recorded claims; this constructs no verified root.
    #[cfg(target_os = "linux")]
    pub(crate) fn path_for_attempt(component: &str) -> String {
        format!("/run/pigloros/sandbox/attempts/{component}/root")
    }

    /// Return the exact D-Bus `s` value for `RootDirectory`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A bounded provider-owned source path for the admitted launcher bind mount.
///
/// Production construction is restricted to the authenticated SIC1 source
/// captured by `AdmittedAttempt`; no caller-selected path can construct it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LauncherSource(String);

impl LauncherSource {
    /// Validate one launcher source path supplied by the provider boundary.
    ///
    /// # Errors
    /// Rejects non-absolute, non-normalized, embedded-NUL, or oversized paths.
    #[cfg(test)]
    pub(crate) fn new(path: impl Into<String>) -> Result<Self, TransientUnitRequestError> {
        let path = path.into();
        if is_normalized_absolute_path(&path) {
            Ok(Self(path))
        } else {
            Err(TransientUnitRequestError::InvalidLauncherSource)
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) const fn admitted(path: String) -> Self {
        Self(path)
    }

    /// Return the exact source for `BindReadOnlyPaths`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The closed ADR-069 execution mode and any mode-specific descriptor.
///
/// Only Local can carry a host-service proxy descriptor. All other modes are
/// structurally unable to add one.
#[derive(Debug)]
pub enum LaunchMode {
    /// Local execution with the host-service proxy descriptor.
    Local { host_service: OwnedFd },
    /// Air-Gapped execution without a host-service descriptor.
    AirGapped,
    /// Replay execution without a host-service descriptor.
    Replay,
    /// Fork execution without a host-service descriptor.
    Fork,
}

/// The unit ends of the adapter's three standard descriptors (ADR-069 R10
/// §4.1): the stdin pipe's read end, the stdout pipe's write end and the
/// provider's checked write-only `/dev/null`.
///
/// Only the provider's channel creation makes one; the provider keeps the
/// other pipe ends. The request moves these into its one submission, so the
/// provider holds no unit end once `StartTransientUnit` returns.
#[derive(Debug)]
pub struct UnitStdio {
    input: OwnedFd,
    output: OwnedFd,
    error: OwnedFd,
}

impl UnitStdio {
    #[cfg(target_os = "linux")]
    pub(crate) const fn new(input: OwnedFd, output: OwnedFd, error: OwnedFd) -> Self {
        Self {
            input,
            output,
            error,
        }
    }

    /// The stdin read end, the stdout write end and the stderr target.
    #[cfg(test)]
    pub(crate) fn into_parts(self) -> (OwnedFd, OwnedFd, OwnedFd) {
        (self.input, self.output, self.error)
    }

    /// Three `/dev/null` descriptors, for requests no adapter runs under.
    #[cfg(test)]
    pub(crate) fn for_test() -> std::io::Result<Self> {
        let null = || {
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/null")
                .map(|file| OwnedFd::from(std::os::fd::OwnedFd::from(file)))
        };
        null().and_then(|input| {
            null().and_then(|output| {
                null().map(|error| Self {
                    input,
                    output,
                    error,
                })
            })
        })
    }
}

/// All per-attempt inputs that the dynamic property compiler is allowed to use.
///
/// The release descriptor is supplied by the existing release-barrier owner,
/// and the standard descriptors by the provider's channel creation. This
/// type neither acquires descriptors nor starts a transient unit.
#[derive(Debug)]
pub struct TransientUnitLaunchInputs {
    root_directory: ActivatedRootDirectory,
    launcher_source: LauncherSource,
    mode: LaunchMode,
    release: OwnedFd,
    invocation: LauncherInvocation,
    stdio: UnitStdio,
}

/// The launcher-mode command the unit runs: `<launcher> launch-barrier
/// <lpv1-hex>` with the exact LPV1 launch parameters (ADR-069 "Trusted
/// launcher and trust binding").
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LauncherInvocation {
    lpv1_hex: String,
}

impl LauncherInvocation {
    /// Encode `parameters` as the single hexadecimal launcher argument.
    ///
    /// # Errors
    /// Returns a protocol error if the record cannot be serialized.
    pub fn from_parameters(
        parameters: &LaunchParameters,
    ) -> Result<Self, SandboxProviderProtocolError> {
        parameters.to_canonical_cbor().map(|bytes| Self {
            lpv1_hex: crate::hex::lower_hex(&bytes),
        })
    }

    /// The `ExecStart=` value: the bind-mounted launcher, its argument vector
    /// and no failure tolerance.
    fn exec_start(&self) -> Vec<(String, Vec<String>, bool)> {
        vec![(
            LAUNCHER_DESTINATION.to_owned(),
            vec![
                LAUNCHER_DESTINATION.to_owned(),
                LAUNCH_BARRIER_ARGUMENT.to_owned(),
                self.lpv1_hex.clone(),
            ],
            false,
        )]
    }
}

/// The `ExecStopPost=` value: the launcher's terminal hold, whose failure is ignored.
fn terminal_hold() -> Vec<(String, Vec<String>, bool)> {
    vec![(
        LAUNCHER_DESTINATION.to_owned(),
        vec![
            LAUNCHER_DESTINATION.to_owned(),
            crate::launcher::TERMINAL_HOLD_MODE.to_owned(),
        ],
        true,
    )]
}

/// The verified attempt root, rechecked immediately before launch (ADR-087
/// §2 step 7).
///
/// It has no public constructor. Only [`crate::VerifiedRootMount::recheck`]
/// mints one, after current RVS1, the control floor and the attached mount
/// identity were checked again. It retains the complete admitted attempt
/// whose entry was rechecked; execution and release require that same context.
/// [`TransientUnitLaunchInputs`] accepts nothing else as `RootDirectory`.
#[derive(Debug, Eq, PartialEq)]
pub struct CheckedRoot {
    root_directory: ActivatedRootDirectory,
    #[cfg(target_os = "linux")]
    admitted: crate::AdmittedAttempt,
    #[cfg(target_os = "linux")]
    root: crate::RootIdentity,
}

impl CheckedRoot {
    #[cfg(target_os = "linux")]
    pub(crate) const fn rechecked(
        root_directory: ActivatedRootDirectory,
        admitted: crate::AdmittedAttempt,
        root: crate::RootIdentity,
    ) -> Self {
        Self {
            root_directory,
            admitted,
            root,
        }
    }

    /// The attached root's mount, mapper and loop device, as the recheck
    /// found them equal to the verified ones.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub const fn root_identity(&self) -> crate::RootIdentity {
        self.root
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn matches_attempt(&self, attempt: &crate::AdmittedAttempt) -> bool {
        self.admitted == *attempt
    }

    /// The rechecked attempt root.
    #[must_use]
    pub const fn root_directory(&self) -> &ActivatedRootDirectory {
        &self.root_directory
    }

    /// A rechecked root for requested-state unit tests, where no mount exists.
    #[cfg(test)]
    pub(crate) fn for_test(
        root_directory: ActivatedRootDirectory,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        #[cfg(target_os = "linux")]
        {
            crate::AdmittedAttempt::for_test(
                crate::test_fixtures::ATTEMPT,
                crate::test_fixtures::authority(),
                pos_reference::sandbox_provider_protocol::SandboxExecutionMode::AirGapped,
            )
            .map(|admitted| Self {
                root_directory,
                admitted,
                root: crate::RootIdentity::FIXTURE,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(Self { root_directory })
        }
    }
}

impl TransientUnitLaunchInputs {
    /// Combine a rechecked root with the other per-attempt launch inputs.
    ///
    /// The root is consumed: one recheck authorizes one launch.
    #[must_use]
    pub fn new(
        root: CheckedRoot,
        launcher_source: LauncherSource,
        mode: LaunchMode,
        release: OwnedFd,
        invocation: LauncherInvocation,
        stdio: UnitStdio,
    ) -> Self {
        Self {
            root_directory: root.root_directory,
            launcher_source,
            mode,
            release,
            invocation,
            stdio,
        }
    }
}

/// An exact D-Bus numeric requested-state value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemdTransientUnitNumericValue {
    /// One exact D-Bus `t` value.
    U64(u64),
    /// A D-Bus `u` descriptor-store limit.
    FileDescriptorStoreMax(u32),
}

impl SystemdTransientUnitNumericValue {
    const fn dbus_signature(self) -> &'static str {
        match self {
            Self::U64(_) => "t",
            Self::FileDescriptorStoreMax(_) => "u",
        }
    }
}

/// One D-Bus requested-state value in the closed transient-unit bundle.
#[derive(Debug)]
pub enum SystemdTransientUnitValue {
    /// One fixed static hardening value.
    Static(SystemdHardeningValue),
    /// A D-Bus `s` root-directory value.
    RootDirectory(String),
    /// A D-Bus `a(ssbt)` launcher bind-mount value.
    BindReadOnlyPaths(Vec<(String, String, bool, u64)>),
    /// A D-Bus `(bas)` syscall-filter value.
    SystemCallFilter((bool, Vec<String>)),
    /// A D-Bus `(bas)` address-family value.
    RestrictAddressFamilies((bool, Vec<String>)),
    /// A D-Bus `t` or `u` numeric property with its exact semantic type.
    Numeric(SystemdTransientUnitNumericValue),
    /// A D-Bus `a(hs)` descriptor array: Unix FD before descriptor name.
    ExtraFileDescriptors(Vec<(OwnedFd, String)>),
    /// A D-Bus `a(ss)` array of tmpfs mount path and mount options.
    TemporaryFileSystem(Vec<(String, String)>),
    /// A command list: path, arguments and ignore-failure.
    ExecCommands(Vec<(String, Vec<String>, bool)>),
    /// A D-Bus `h` standard descriptor of the unit (ADR-069 R10 §4.2).
    ///
    /// The one submission moves it out, so it is `None` afterwards: the
    /// request keeps no unit end once `StartTransientUnit` was called. A
    /// `None` descriptor cannot be submitted.
    StandardDescriptor(Option<OwnedFd>),
}

impl SystemdTransientUnitValue {
    /// The value as RQE1 records it: its submitted shape, and for the
    /// descriptor array only the names.
    fn requested_configuration(&self) -> RequestedConfigurationValue {
        let typed = match self {
            Self::Static(value) => SystemdTransientUnitReadbackValue::Static((*value).into()),
            Self::RootDirectory(path) => SystemdTransientUnitReadbackValue::String(path.clone()),
            Self::BindReadOnlyPaths(paths) => {
                SystemdTransientUnitReadbackValue::BindReadOnlyPaths(paths.clone())
            }
            Self::SystemCallFilter(names) | Self::RestrictAddressFamilies(names) => {
                SystemdTransientUnitReadbackValue::BoolStringArray(names.clone())
            }
            Self::Numeric(SystemdTransientUnitNumericValue::U64(value)) => {
                SystemdTransientUnitReadbackValue::U64(*value)
            }
            Self::Numeric(SystemdTransientUnitNumericValue::FileDescriptorStoreMax(value)) => {
                SystemdTransientUnitReadbackValue::U32(*value)
            }
            Self::ExtraFileDescriptors(_) | Self::StandardDescriptor(_) => {
                return self.descriptor_configuration()
            }
            Self::TemporaryFileSystem(mounts) => {
                SystemdTransientUnitReadbackValue::TemporaryFileSystem(mounts.clone())
            }
            Self::ExecCommands(commands) => {
                SystemdTransientUnitReadbackValue::ExecCommands(commands.clone())
            }
        };
        RequestedConfigurationValue::Typed(typed)
    }

    /// A descriptor-carrying value as RQE1 records it: the descriptor
    /// array's names, and nothing of a standard descriptor.
    fn descriptor_configuration(&self) -> RequestedConfigurationValue {
        match self {
            Self::ExtraFileDescriptors(descriptors) => {
                RequestedConfigurationValue::DescriptorNames(
                    descriptors.iter().map(|(_, name)| name.clone()).collect(),
                )
            }
            _ => RequestedConfigurationValue::Descriptor,
        }
    }

    /// The same name-list kind carrying `value`.
    const fn with_names(&self, value: (bool, Vec<String>)) -> Self {
        if matches!(self, Self::SystemCallFilter(_)) {
            Self::SystemCallFilter(value)
        } else {
            Self::RestrictAddressFamilies(value)
        }
    }

    /// Readback equality of the array-valued kinds; anything else differs.
    fn collection_matches(&self, observed: &SystemdTransientUnitReadbackValue) -> bool {
        match (self, observed) {
            (
                Self::BindReadOnlyPaths(expected),
                SystemdTransientUnitReadbackValue::BindReadOnlyPaths(actual),
            ) => expected == actual,
            (Self::ExtraFileDescriptors(_) | Self::StandardDescriptor(_), _) => {
                self.descriptor_matches(observed)
            }
            (
                Self::TemporaryFileSystem(expected),
                SystemdTransientUnitReadbackValue::TemporaryFileSystem(actual),
            ) => expected == actual,
            (
                Self::ExecCommands(expected),
                SystemdTransientUnitReadbackValue::ExecCommands(actual),
            ) => expected == actual,
            _ => false,
        }
    }

    /// Readback equality of the descriptor-carrying kinds: the array's
    /// names, and a standard descriptor's name, which reads back empty unless
    /// an enum is `fd` (R10 §4.3). Anything else differs.
    fn descriptor_matches(&self, observed: &SystemdTransientUnitReadbackValue) -> bool {
        match (self, observed) {
            (
                Self::ExtraFileDescriptors(expected),
                SystemdTransientUnitReadbackValue::StringArray(actual),
            ) => expected.iter().map(|(_, name)| name).eq(actual.iter()),
            (Self::StandardDescriptor(_), SystemdTransientUnitReadbackValue::String(name)) => {
                name.is_empty()
            }
            _ => false,
        }
    }

    /// The signature of the array-valued and descriptor-carrying kinds;
    /// `a(ss)` is the last of them.
    const fn collection_signature(&self) -> &'static str {
        match self {
            Self::BindReadOnlyPaths(_) => "a(ssbt)",
            Self::ExtraFileDescriptors(_) | Self::StandardDescriptor(_) => {
                self.descriptor_signature()
            }
            Self::ExecCommands(_) => "a(sasb)",
            _ => "a(ss)",
        }
    }

    /// The signature of the descriptor-carrying kinds: a standard
    /// descriptor's `h`, the descriptor array's `a(hs)`.
    const fn descriptor_signature(&self) -> &'static str {
        match self {
            Self::StandardDescriptor(_) => "h",
            _ => "a(hs)",
        }
    }

    fn try_clone_for_submission(&self) -> Result<Self, zbus::Error> {
        match self {
            Self::Static(value) => Ok(Self::Static(*value)),
            Self::RootDirectory(value) => Ok(Self::RootDirectory(value.clone())),
            Self::BindReadOnlyPaths(value) => Ok(Self::BindReadOnlyPaths(value.clone())),
            Self::SystemCallFilter(value) | Self::RestrictAddressFamilies(value) => {
                Ok(self.with_names(value.clone()))
            }
            Self::Numeric(value) => Ok(Self::Numeric(*value)),
            Self::ExtraFileDescriptors(value) => {
                clone_descriptors(value).map(Self::ExtraFileDescriptors)
            }
            lists => lists.clone_lists(),
        }
    }

    /// Clone the list-valued kinds that carry no descriptor. Every other kind
    /// is named, so a new kind does not compile until it is placed.
    fn clone_lists(&self) -> Result<Self, zbus::Error> {
        match self {
            Self::TemporaryFileSystem(value) => Ok(Self::TemporaryFileSystem(value.clone())),
            Self::ExecCommands(value) => Ok(Self::ExecCommands(value.clone())),
            Self::Static(_)
            | Self::RootDirectory(_)
            | Self::BindReadOnlyPaths(_)
            | Self::SystemCallFilter(_)
            | Self::RestrictAddressFamilies(_)
            | Self::Numeric(_)
            | Self::ExtraFileDescriptors(_)
            | Self::StandardDescriptor(_) => Err(zbus::Error::IncorrectType),
        }
    }
}

/// The last dynamic properties: descriptors, the `/work` mount, the start and terminal hold
/// commands and the three standard descriptors.
fn tail_properties(
    descriptors: Vec<(OwnedFd, String)>,
    service_limits: &SystemdServiceLimits,
    invocation: &LauncherInvocation,
    stdio: UnitStdio,
) -> [SystemdTransientUnitProperty; 8] {
    let standard = |kind, descriptor| {
        SystemdTransientUnitProperty::new(
            SystemdTransientUnitPropertyKind::Dynamic(kind),
            SystemdTransientUnitValue::StandardDescriptor(Some(descriptor)),
        )
    };
    [
        SystemdTransientUnitProperty::new(
            SystemdTransientUnitPropertyKind::Dynamic(
                SystemdDynamicPropertyKind::ExtraFileDescriptors,
            ),
            SystemdTransientUnitValue::ExtraFileDescriptors(descriptors),
        ),
        SystemdTransientUnitProperty::new(
            SystemdTransientUnitPropertyKind::Dynamic(
                SystemdDynamicPropertyKind::TemporaryFileSystem,
            ),
            SystemdTransientUnitValue::TemporaryFileSystem(service_limits.temporary_file_systems()),
        ),
        SystemdTransientUnitProperty::new(
            SystemdTransientUnitPropertyKind::Dynamic(SystemdDynamicPropertyKind::ExecStart),
            SystemdTransientUnitValue::ExecCommands(invocation.exec_start()),
        ),
        SystemdTransientUnitProperty::new(
            SystemdTransientUnitPropertyKind::Dynamic(SystemdDynamicPropertyKind::ExecStopPost),
            SystemdTransientUnitValue::ExecCommands(terminal_hold()),
        ),
        SystemdTransientUnitProperty::new(
            SystemdTransientUnitPropertyKind::Dynamic(SystemdDynamicPropertyKind::TimeoutStopUSec),
            SystemdTransientUnitValue::Numeric(SystemdTransientUnitNumericValue::U64(
                TERMINAL_HOLD_STOP_TIMEOUT_USEC,
            )),
        ),
        standard(
            SystemdDynamicPropertyKind::StandardInputFileDescriptor,
            stdio.input,
        ),
        standard(
            SystemdDynamicPropertyKind::StandardOutputFileDescriptor,
            stdio.output,
        ),
        standard(
            SystemdDynamicPropertyKind::StandardErrorFileDescriptor,
            stdio.error,
        ),
    ]
}

fn clone_descriptors(
    descriptors: &[(OwnedFd, String)],
) -> Result<Vec<(OwnedFd, String)>, zbus::Error> {
    descriptors
        .iter()
        .map(|(descriptor, name)| {
            Fd::from(descriptor)
                .try_to_owned()
                .map(|descriptor| (OwnedFd::from(descriptor), name.clone()))
        })
        .collect()
}

/// One named typed property ready for `StartTransientUnit` serialization.
#[derive(Debug)]
pub struct SystemdTransientUnitProperty {
    kind: SystemdTransientUnitPropertyKind,
    value: SystemdTransientUnitValue,
}

impl SystemdTransientUnitProperty {
    const fn new(kind: SystemdTransientUnitPropertyKind, value: SystemdTransientUnitValue) -> Self {
        Self { kind, value }
    }

    /// Return the exact systemd property name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.kind.name()
    }

    /// Return the typed property value.
    #[must_use]
    pub const fn value(&self) -> &SystemdTransientUnitValue {
        &self.value
    }

    /// Return the exact D-Bus signature for this named requested property.
    #[must_use]
    pub const fn dbus_signature(&self) -> &'static str {
        match &self.value {
            SystemdTransientUnitValue::Static(value) => value.dbus_signature(),
            SystemdTransientUnitValue::RootDirectory(_) => "s",
            SystemdTransientUnitValue::SystemCallFilter(_)
            | SystemdTransientUnitValue::RestrictAddressFamilies(_) => "(bas)",
            SystemdTransientUnitValue::Numeric(value) => value.dbus_signature(),
            collection => collection.collection_signature(),
        }
    }

    fn readback_matches(
        &self,
        observed: &SystemdTransientUnitReadback,
        system_call_filter: &SystemCallFilter,
    ) -> bool {
        observed.name == self.name()
            && match (&self.value, &observed.value) {
                (
                    SystemdTransientUnitValue::Numeric(
                        SystemdTransientUnitNumericValue::FileDescriptorStoreMax(expected),
                    ),
                    SystemdTransientUnitReadbackValue::U32(actual),
                ) => expected == actual,
                (
                    SystemdTransientUnitValue::Static(expected),
                    SystemdTransientUnitReadbackValue::Static(actual),
                ) => actual == &SystemdHardeningReadbackValue::from(*expected),
                (
                    SystemdTransientUnitValue::RootDirectory(expected),
                    SystemdTransientUnitReadbackValue::String(actual),
                ) => expected == actual,
                (
                    SystemdTransientUnitValue::SystemCallFilter(_),
                    SystemdTransientUnitReadbackValue::BoolStringArray(actual),
                ) => system_call_filter.verify_readback(actual).is_ok(),
                (
                    SystemdTransientUnitValue::RestrictAddressFamilies(expected),
                    SystemdTransientUnitReadbackValue::BoolStringArray(actual),
                ) => expected == actual,
                (
                    SystemdTransientUnitValue::Numeric(SystemdTransientUnitNumericValue::U64(
                        expected,
                    )),
                    SystemdTransientUnitReadbackValue::U64(actual),
                ) => expected == actual,
                (expected, actual) => expected.collection_matches(actual),
            }
    }

    /// The value to submit: a standard descriptor is moved out, every other
    /// value is duplicated.
    fn take_for_submission(&mut self) -> Result<Self, zbus::Error> {
        let value = match &mut self.value {
            SystemdTransientUnitValue::StandardDescriptor(descriptor) => Ok(
                SystemdTransientUnitValue::StandardDescriptor(descriptor.take()),
            ),
            value => value.try_clone_for_submission(),
        };
        Self::from_cloned_value(self.kind, value)
    }

    fn from_cloned_value(
        kind: SystemdTransientUnitPropertyKind,
        value: Result<SystemdTransientUnitValue, zbus::Error>,
    ) -> Result<Self, zbus::Error> {
        Ok(Self {
            kind,
            value: value?,
        })
    }
}

impl SystemdTransientUnitPropertyAccess for SystemdTransientUnitProperty {
    fn kind(&self) -> SystemdTransientUnitPropertyKind {
        self.kind
    }

    fn into_parts(self) -> (&'static str, SystemdTransientUnitValue) {
        (self.kind.name(), self.value)
    }
}

/// One requested property as RQE1 records it (ADR-069 R9 §4.3): the exact
/// typed value passed to `StartTransientUnit`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestedConfigurationProperty {
    name: &'static str,
    value: RequestedConfigurationValue,
}

impl RequestedConfigurationProperty {
    /// The exact systemd property name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The submitted value.
    #[must_use]
    pub const fn value(&self) -> &RequestedConfigurationValue {
        &self.value
    }
}

/// One submitted value as RQE1 records it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestedConfigurationValue {
    /// A value in the shape, and with the D-Bus signature, it was submitted.
    Typed(SystemdTransientUnitReadbackValue),
    /// The `ExtraFileDescriptors` (`a(hs)`) names, in submission order.
    /// Descriptor numbers are process-local and never recorded.
    DescriptorNames(Vec<String>),
    /// One standard descriptor (`h`, RQE1 code 10): nothing is recorded.
    Descriptor,
}

/// A typed observed transient-unit property used by the request verifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemdTransientUnitReadback {
    name: String,
    value: SystemdTransientUnitReadbackValue,
}

/// One manager-only property observed separately from the requested bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemdManagerReadback {
    property: SystemdManagerReadbackOnlyProperty,
    value: String,
}

impl SystemdManagerReadback {
    /// Record one typed effective manager default without making it a request.
    #[must_use]
    pub fn new(property: SystemdManagerReadbackOnlyProperty, value: impl Into<String>) -> Self {
        Self {
            property,
            value: value.into(),
        }
    }

    /// Return the observed manager-only property identity.
    #[must_use]
    pub const fn property(&self) -> SystemdManagerReadbackOnlyProperty {
        self.property
    }

    /// Return the observed manager-default D-Bus `s` value.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl SystemdTransientUnitReadback {
    /// Construct one typed manager readback property.
    #[must_use]
    pub fn new(name: impl Into<String>, value: SystemdTransientUnitReadbackValue) -> Self {
        Self {
            name: name.into(),
            value,
        }
    }

    /// Return the exact systemd property name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return the typed observed value.
    #[must_use]
    pub const fn value(&self) -> &SystemdTransientUnitReadbackValue {
        &self.value
    }
}

/// One permitted typed manager readback value for the dynamic request verifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SystemdTransientUnitReadbackValue {
    /// One static hardening value with its exact D-Bus type.
    Static(SystemdHardeningReadbackValue),
    /// A D-Bus `s` value.
    String(String),
    /// A D-Bus `a(ssbt)` value.
    BindReadOnlyPaths(Vec<(String, String, bool, u64)>),
    /// A D-Bus `(bas)` value.
    BoolStringArray((bool, Vec<String>)),
    /// A D-Bus `as` value.
    StringArray(Vec<String>),
    /// A D-Bus `a(ss)` value.
    TemporaryFileSystem(Vec<(String, String)>),
    /// The path, argument vector and ignore-failure flag of each command; systemd's timestamps,
    /// PID and status fields are not compared.
    ExecCommands(Vec<(String, Vec<String>, bool)>),
    /// A D-Bus `u` value.
    U32(u32),
    /// A D-Bus `t` value.
    U64(u64),
}

/// A manager property that is observed but never sent in this request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemdManagerReadbackOnlyProperty {
    /// Systemd's inert effective default when no `RootImage` is requested.
    RootImagePolicy,
}

impl SystemdManagerReadbackOnlyProperty {
    /// Return the manager property name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RootImagePolicy => "RootImagePolicy",
        }
    }

    /// Return the required observed D-Bus signature.
    #[must_use]
    pub const fn dbus_signature(self) -> &'static str {
        match self {
            Self::RootImagePolicy => "s",
        }
    }
}

/// Closed failures at the dynamic transient-unit property boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TransientUnitRequestError {
    /// The activated root path is outside the closed provider-owned path form.
    #[error("activated root directory is not a bounded normalized /run path")]
    InvalidRootDirectory,
    /// The launcher source is outside the closed provider-owned path form.
    #[error("launcher source is not a bounded normalized absolute path")]
    InvalidLauncherSource,
    /// Observed properties differ from the exact dynamic requested-state contract.
    #[error("systemd transient-unit dynamic readback differs from the prescribed bundle")]
    ReadbackMismatch,
}

/// One complete typed systemd transient-unit request.
///
/// It composes static hardening, selected SCS1 syscall filtering, exact ELM1
/// service limits, and per-attempt dynamic fields without a D-Bus connection,
/// process execution, descriptor acquisition, or admission decision.
pub struct TransientUnitRequest {
    properties: Vec<SystemdTransientUnitProperty>,
    system_call_filter: SystemCallFilter,
    profile: AttemptEvidenceProfile,
}

impl TransientUnitRequest {
    /// The exact stop-post command tuple, including its ignore-failure flag.
    pub(crate) fn terminal_hold_command() -> (String, Vec<String>, bool) {
        (
            LAUNCHER_DESTINATION.to_owned(),
            vec![
                LAUNCHER_DESTINATION.to_owned(),
                TERMINAL_HOLD_ARGUMENT.to_owned(),
            ],
            true,
        )
    }

    /// Compile one deterministic closed transient-unit property bundle.
    #[must_use]
    pub fn compile(
        inputs: TransientUnitLaunchInputs,
        system_call_filter: SystemCallFilter,
        service_limits: &SystemdServiceLimits,
        profile: AttemptEvidenceProfile,
    ) -> Self {
        let TransientUnitLaunchInputs {
            root_directory,
            launcher_source,
            mode,
            release,
            invocation,
            stdio,
        } = inputs;
        let (address_families, descriptors) = match mode {
            LaunchMode::Local { host_service } => (
                (true, vec!["AF_UNIX".to_owned()]),
                vec![
                    (host_service, HOST_SERVICE_DESCRIPTOR_NAME.to_owned()),
                    (release, RELEASE_DESCRIPTOR_NAME.to_owned()),
                ],
            ),
            LaunchMode::AirGapped | LaunchMode::Replay | LaunchMode::Fork => (
                (true, Vec::new()),
                vec![(release, RELEASE_DESCRIPTOR_NAME.to_owned())],
            ),
        };
        let mut properties =
            Vec::with_capacity(TransientUnitHardening::requested_properties().len() + 20);
        for property in TransientUnitHardening::requested_properties() {
            properties.push(SystemdTransientUnitProperty::new(
                SystemdTransientUnitPropertyKind::Hardening(*property),
                SystemdTransientUnitValue::Static(property.value()),
            ));
            if *property == SystemdHardeningProperty::TypeExec {
                properties.push(SystemdTransientUnitProperty::new(
                    SystemdTransientUnitPropertyKind::Dynamic(
                        SystemdDynamicPropertyKind::RootDirectory,
                    ),
                    SystemdTransientUnitValue::RootDirectory(root_directory.as_str().to_owned()),
                ));
                properties.push(SystemdTransientUnitProperty::new(
                    SystemdTransientUnitPropertyKind::Dynamic(
                        SystemdDynamicPropertyKind::BindReadOnlyPaths,
                    ),
                    SystemdTransientUnitValue::BindReadOnlyPaths(vec![(
                        launcher_source.as_str().to_owned(),
                        LAUNCHER_DESTINATION.to_owned(),
                        false,
                        0,
                    )]),
                ));
            }
            if *property == SystemdHardeningProperty::SystemCallErrorNumber {
                properties.push(SystemdTransientUnitProperty::new(
                    SystemdTransientUnitPropertyKind::Dynamic(
                        SystemdDynamicPropertyKind::SystemCallFilter,
                    ),
                    SystemdTransientUnitValue::SystemCallFilter(
                        system_call_filter.requested_property(),
                    ),
                ));
                properties.push(SystemdTransientUnitProperty::new(
                    SystemdTransientUnitPropertyKind::Dynamic(
                        SystemdDynamicPropertyKind::RestrictAddressFamilies,
                    ),
                    SystemdTransientUnitValue::RestrictAddressFamilies(address_families.clone()),
                ));
            }
        }
        properties.extend(SystemdOperatingLimitProperty::ALL.map(|limit| {
            SystemdTransientUnitProperty::new(
                SystemdTransientUnitPropertyKind::Dynamic(
                    SystemdDynamicPropertyKind::OperatingLimit(limit),
                ),
                SystemdTransientUnitValue::Numeric(SystemdTransientUnitNumericValue::U64(
                    service_limits.value(limit),
                )),
            )
        }));
        properties.push(SystemdTransientUnitProperty::new(
            SystemdTransientUnitPropertyKind::Dynamic(
                SystemdDynamicPropertyKind::FileDescriptorStoreMax,
            ),
            SystemdTransientUnitValue::Numeric(
                SystemdTransientUnitNumericValue::FileDescriptorStoreMax(0),
            ),
        ));
        properties.extend(tail_properties(
            descriptors,
            service_limits,
            &invocation,
            stdio,
        ));
        properties.extend(
            Self::terminal_hold_properties(profile)
                .into_iter()
                .flatten(),
        );
        Self {
            properties,
            system_call_filter,
            profile,
        }
    }

    fn terminal_hold_properties(
        profile: AttemptEvidenceProfile,
    ) -> Option<[SystemdTransientUnitProperty; 2]> {
        (profile == AttemptEvidenceProfile::SystemdTerminalHold).then(|| {
            [
                SystemdTransientUnitProperty::new(
                    SystemdTransientUnitPropertyKind::Dynamic(
                        SystemdDynamicPropertyKind::ExecStopPost,
                    ),
                    SystemdTransientUnitValue::ExecCommands(vec![Self::terminal_hold_command()]),
                ),
                SystemdTransientUnitProperty::new(
                    SystemdTransientUnitPropertyKind::Dynamic(
                        SystemdDynamicPropertyKind::TimeoutStopUSec,
                    ),
                    SystemdTransientUnitValue::Numeric(SystemdTransientUnitNumericValue::U64(
                        pos_reference::sandbox_provider_protocol::TERMINAL_STOP_TIMEOUT_USEC,
                    )),
                ),
            ]
        })
    }

    pub(crate) const fn profile(&self) -> AttemptEvidenceProfile {
        self.profile
    }

    /// Return the complete ordered requested-state property sequence.
    #[must_use]
    pub fn requested_properties(&self) -> &[SystemdTransientUnitProperty] {
        &self.properties
    }

    /// The requested properties as RQE1 records them, in request order.
    #[must_use]
    pub fn requested_configuration(&self) -> Vec<RequestedConfigurationProperty> {
        self.properties
            .iter()
            .map(|property| RequestedConfigurationProperty {
                name: property.name(),
                value: property.value.requested_configuration(),
            })
            .collect()
    }

    /// The properties to submit, once: the standard descriptors are moved
    /// into them and every other descriptor is duplicated.
    pub(crate) fn requested_properties_for_submission(
        &mut self,
    ) -> Result<Vec<SystemdTransientUnitProperty>, zbus::Error> {
        self.properties
            .iter_mut()
            .map(SystemdTransientUnitProperty::take_for_submission)
            .collect()
    }

    /// Verify complete ordered typed manager readback for this compiled request.
    ///
    /// `RootImagePolicy` is intentionally absent because it is manager readback
    /// only, never a requested property or signature-admission evidence.
    ///
    /// # Errors
    /// Rejects missing, extra, reordered, renamed, mistyped, or substituted
    /// dynamic properties before a later execution or release transition.
    pub fn verify_readback(
        &self,
        readback: &[SystemdTransientUnitReadback],
    ) -> Result<(), TransientUnitRequestError> {
        if readback.len() == self.properties.len()
            && readback
                .iter()
                .zip(&self.properties)
                .all(|(observed, requested)| {
                    requested.readback_matches(observed, &self.system_call_filter)
                })
        {
            Ok(())
        } else {
            Err(TransientUnitRequestError::ReadbackMismatch)
        }
    }
}

mod evidence;

pub use evidence::{
    unverified_requested_configuration, verified_requested_configuration, RequestedConfiguration,
};

#[cfg(test)]
fn is_normalized_absolute_path(path: &str) -> bool {
    path.len() < MAX_PROVIDER_PATH_BYTES
        && path.starts_with('/')
        && path.len() > 1
        && !path.ends_with('/')
        && !path.as_bytes().contains(&0)
        && path
            .split('/')
            .skip(1)
            .all(|component| !component.is_empty() && component != "." && component != "..")
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
