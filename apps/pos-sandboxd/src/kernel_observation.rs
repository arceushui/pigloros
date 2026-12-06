//! The kernel observation of one released attempt unit (ADR-069 R9 §4.4).
//!
//! [`observe_unit`] derives the typed `kernel-observation` of KOE1 without
//! process creation and without `unsafe`: it anchors the manager's `MainPID`
//! with a pidfd and a `/proc/<MainPID>` directory descriptor proved to be
//! procfs, reads the identity again, and reads every per-process fact through
//! that descriptor while the pidfd shows the process alive. The `exe`, `ns/*`
//! and `root` entries are procfs magic links whose *targets* are the
//! evidence, so their final component is always followed. The release
//! recheck runs the same procedure again and requires an equal observation.
//!
//! [`observation_evidence`] turns a frozen observation into the attempt's
//! KOE1 through the `pos_reference` encoder; its self-digest is the
//! `observed_state_digest` that `ReleaseV1` binds.

use std::fs::File;
use std::io::Read;
use std::num::NonZeroU64;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Instant;

use pos_reference::sandbox_provider_protocol::{
    BlockIdentity, CgroupIdentity, DeviceNumber as EvidenceDevice, FdIdentity,
    KernelObservationEvidence, KernelObservationEvidenceFields, KernelObservationStatus,
    LocalNetworkReadback, NamespaceIdentity, ObservedKernelState, RootMount,
    SandboxProviderProtocolError, WorkMountFacts,
};
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::fs::{
    fstat, fstatfs, major, minor, open, openat, openat2, statx, AtFlags, Mode, OFlags,
    ResolveFlags, StatxFlags, PROC_SUPER_MAGIC,
};
use rustix::io::Errno;
use rustix::process::pidfd_open;
use rustix::process::Pid;
use rustix::process::PidfdFlags;

use crate::namespace_network::{UnitNetworkCheck, UnitNetworkError};
use crate::{
    EffectiveLimitError, NetworkReadback, ObservedReadback, ObservedReadbackUnavailable,
    ReadbackError, WorkCapacity,
};

mod terminal_helper;

/// The five namespace types KOE1 records before the network namespace, in
/// its order.
const OTHER_NAMESPACES: [&str; 5] = ["mnt", "pid", "ipc", "uts", "user"];
/// The network namespace, KOE1's sixth.
const NET: &str = "net";
/// Where the procfs directories are, and the unit's `/work` beneath one,
/// reached through its `root` magic link.
const PROC_PATHS: ProcPaths<'static> = ProcPaths {
    proc: "/proc",
    work: "root/work",
};
/// The most `cgroup.procs` bytes read; `pids.max` keeps real lists far below.
const MAX_PROCS_BYTES: u64 = 1 << 20;
/// Kernel device-number bounds: 12 major bits and 20 minor bits.
const MAX_MAJOR: u32 = 4095;
const MAX_MINOR: u32 = 1_048_575;
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);
const READ: OFlags = OFlags::RDONLY.union(OFlags::CLOEXEC);
/// A path handle, opened for its identity only.
const PATH: OFlags = OFlags::PATH.union(OFlags::CLOEXEC);
/// The launcher's own resolution of the adapter path: beneath the root,
/// without any symlink or magic link (`launcher::adapter`).
/// `RESOLVE_NO_SYMLINKS` implies `RESOLVE_NO_MAGICLINKS` (openat2(2)).
const ADAPTER_RESOLVE: ResolveFlags = ResolveFlags::BENEATH.union(ResolveFlags::NO_SYMLINKS);

/// A kernel device number as `major:minor`, never a raw `st_dev`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceNumber {
    major: u32,
    minor: u32,
}

impl DeviceNumber {
    /// The pair, if it is within the kernel's 12-bit major and 20-bit minor.
    pub(crate) const fn new(major: u32, minor: u32) -> Option<Self> {
        if major <= MAX_MAJOR && minor <= MAX_MINOR {
            Some(Self { major, minor })
        } else {
            None
        }
    }

    /// Split a `st_dev` with the kernel's encoding.
    fn of(device: u64) -> Result<Self, KernelObservationError> {
        Self::new(major(device), minor(device)).ok_or(KernelObservationError::Device)
    }

    /// The major number.
    #[must_use]
    pub const fn major(self) -> u32 {
        self.major
    }

    /// The minor number.
    #[must_use]
    pub const fn minor(self) -> u32 {
        self.minor
    }

    /// The R9 `cgroup-identity` of a cgroup directory's `st_dev` and inode
    /// (ADR-069 R9 §4.1: a device is always `[major, minor]`); `None` for a
    /// device outside the kernel's bounds.
    pub(crate) fn cgroup_evidence(
        (device, inode): (u64, u64),
    ) -> Option<pos_reference::sandbox_provider_protocol::CgroupIdentity> {
        Self::new(major(device), minor(device)).map(|device| {
            pos_reference::sandbox_provider_protocol::CgroupIdentity {
                major: device.major,
                minor: device.minor,
                inode,
            }
        })
    }
}

/// A device and inode: the identity of a cgroup directory or a namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelIdentity {
    device: DeviceNumber,
    inode: u64,
}

impl KernelIdentity {
    pub(crate) fn of(device: u64, inode: u64) -> Result<Self, KernelObservationError> {
        DeviceNumber::of(device).map(|device| Self { device, inode })
    }

    /// The device of the filesystem holding the inode.
    #[must_use]
    pub const fn device(self) -> DeviceNumber {
        self.device
    }

    /// The inode number.
    #[must_use]
    pub const fn inode(self) -> u64 {
        self.inode
    }
}

/// The six namespace identities of one process: mnt, pid, ipc, uts, user, net.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamespaceSet([KernelIdentity; 6]);

impl NamespaceSet {
    /// The identities in KOE1 order.
    #[must_use]
    pub const fn identities(&self) -> &[KernelIdentity; 6] {
        &self.0
    }

    /// Read every namespace through `procdir`, following each magic link.
    fn read(procdir: BorrowedFd<'_>) -> Result<Self, KernelObservationError> {
        Self::read_retaining(procdir).map(|(namespaces, _)| namespaces)
    }

    /// [`Self::read`], and the descriptor of the network namespace whose
    /// identity it read, kept so that the unit network check reads the very
    /// namespace the observation names (ADR-069 R14 N12).
    fn read_retaining(procdir: BorrowedFd<'_>) -> Result<(Self, OwnedFd), KernelObservationError> {
        let mut identities = [KernelIdentity {
            device: DeviceNumber { major: 0, minor: 0 },
            inode: 0,
        }; 6];
        for (slot, name) in identities.iter_mut().zip(OTHER_NAMESPACES) {
            *slot = namespace(procdir, name)?;
        }
        let (net, descriptor) = namespace_file(procdir, NET)?;
        identities[5] = net;
        Ok((Self(identities), descriptor))
    }

    /// Whether no namespace of `self` is the same-type namespace of `other`.
    fn isolated_from(&self, other: &Self) -> bool {
        self.0
            .iter()
            .zip(&other.0)
            .all(|(own, theirs)| own != theirs)
    }

    /// Namespaces that share no identity with `other`: every inode moved.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn for_test_shifted(other: &Self) -> Self {
        Self(other.0.map(|identity| KernelIdentity {
            inode: identity.inode ^ 1,
            ..identity
        }))
    }
}

/// The provider's own namespaces, retained once at startup and the same for
/// every attempt of one runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderNamespaces(NamespaceSet);

impl ProviderNamespaces {
    #[cfg(feature = "test-support")]
    pub(crate) fn observe_process(pid: u32) -> Result<Self, KernelObservationError> {
        let process = ProcessAnchor::open(PROC_PATHS.proc, pid)?;
        while_alive(
            process.pidfd.as_fd(),
            || NamespaceSet::read(process.procdir.as_fd()),
            |error| error,
        )
        .map(Self)
    }

    /// Observe the provider's namespaces through `/proc/self`.
    ///
    /// # Errors
    /// Fails when `/proc/self` or one of its namespaces cannot be read.
    pub fn observe() -> Result<Self, KernelObservationError> {
        Self::observe_at("/proc/self")
    }

    /// The namespaces of the procfs process directory at `procdir`, which is
    /// trusted only on procfs, as a unit's is.
    fn observe_at(procdir: &str) -> Result<Self, KernelObservationError> {
        open(procdir, DIRECTORY, Mode::empty())
            .map_err(KernelObservationError::ProcDirectory)
            .and_then(|procdir| procfs(procdir.as_fd()).map(|()| procdir))
            .and_then(|procdir| NamespaceSet::read(procdir.as_fd()))
            .map(Self)
    }

    /// The identities.
    #[must_use]
    pub const fn namespaces(&self) -> &NamespaceSet {
        &self.0
    }

    #[cfg(test)]
    pub(crate) const fn for_test(namespaces: NamespaceSet) -> Self {
        Self(namespaces)
    }
}

/// One block device generation: its number and disk sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockDevice {
    device: DeviceNumber,
    diskseq: NonZeroU64,
}

impl BlockDevice {
    pub(crate) fn of((major, minor): (u32, u32), diskseq: NonZeroU64) -> Option<Self> {
        DeviceNumber::new(major, minor).map(|device| Self { device, diskseq })
    }

    /// The device number.
    #[must_use]
    pub const fn device(self) -> DeviceNumber {
        self.device
    }

    /// The disk sequence.
    #[must_use]
    pub const fn diskseq(self) -> NonZeroU64 {
        self.diskseq
    }
}

/// The verified attached root: its mount, its mapper and its loop device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootIdentity {
    mount_id: u64,
    mapper: BlockDevice,
    loop_device: BlockDevice,
}

impl RootIdentity {
    pub(crate) const fn new(mount_id: u64, mapper: BlockDevice, loop_device: BlockDevice) -> Self {
        Self {
            mount_id,
            mapper,
            loop_device,
        }
    }

    /// The attached root's mount ID.
    #[must_use]
    pub const fn mount_id(self) -> u64 {
        self.mount_id
    }

    /// The device-mapper device; the root mount's device is the same.
    #[must_use]
    pub const fn mapper(self) -> BlockDevice {
        self.mapper
    }

    /// The loop device under the mapper.
    #[must_use]
    pub const fn loop_device(self) -> BlockDevice {
        self.loop_device
    }

    /// A root for tests, where no mount exists.
    #[cfg(test)]
    pub(crate) const FIXTURE: Self = Self {
        mount_id: 301,
        mapper: BlockDevice {
            device: DeviceNumber {
                major: 253,
                minor: 3,
            },
            diskseq: NonZeroU64::MIN,
        },
        loop_device: BlockDevice {
            device: DeviceNumber { major: 7, minor: 0 },
            diskseq: NonZeroU64::MAX,
        },
    };
}

/// The unit's `/work` mount and its capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkMount {
    mount_id: u64,
    capacity_bytes: u64,
}

impl WorkMount {
    /// The mount ID.
    #[must_use]
    pub const fn mount_id(self) -> u64 {
        self.mount_id
    }

    /// The capacity in bytes.
    #[must_use]
    pub const fn capacity_bytes(self) -> u64 {
        self.capacity_bytes
    }
}

/// `/work` after the payload exited: its mount, capacity and free space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkUsage {
    mount: WorkMount,
    available_bytes: u64,
}

impl WorkUsage {
    /// `/work` as mount `mount_id` of `capacity_bytes` with
    /// `available_bytes` free, for the terminal records' tests.
    #[cfg(test)]
    pub(crate) const fn for_test(mount_id: u64, capacity_bytes: u64, available_bytes: u64) -> Self {
        Self {
            mount: WorkMount {
                mount_id,
                capacity_bytes,
            },
            available_bytes,
        }
    }

    /// Observe the retained `/work` handle again, before teardown.
    ///
    /// # Errors
    /// Fails when the handle is no longer a tmpfs mount root or cannot be read.
    pub fn observe(work: &File) -> Result<Self, KernelObservationError> {
        let mount = work_mount(work)?;
        fstatfs(work)
            .map_err(KernelObservationError::WorkRead)
            .and_then(|filesystem| {
                u64::try_from(filesystem.f_bsize)
                    .ok()
                    .and_then(|size| size.checked_mul(filesystem.f_bavail))
                    .ok_or(KernelObservationError::WorkCapacity)
            })
            .map(|available_bytes| Self {
                mount,
                available_bytes,
            })
    }

    /// The mount and its capacity.
    #[must_use]
    pub const fn mount(self) -> WorkMount {
        self.mount
    }

    /// The free bytes.
    #[must_use]
    pub const fn available_bytes(self) -> u64 {
        self.available_bytes
    }
}

/// The typed KOE1 `kernel-observation` of one released unit.
///
/// Two observations of the same unrestarted process are equal; the release
/// recheck relies on that equality.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KernelObservation {
    invocation_id: [u8; 16],
    main_pid: u32,
    launcher: FdIdentity,
    adapter: FdIdentity,
    root: RootIdentity,
    cgroup: KernelIdentity,
    namespaces: NamespaceSet,
    provider_namespaces: NamespaceSet,
    observed_fdl1_digest: [u8; 32],
    work: Option<WorkMount>,
    network: Option<LocalNetworkReadback>,
}

impl KernelObservation {
    /// The unit's `InvocationID`.
    #[must_use]
    pub const fn invocation_id(&self) -> [u8; 16] {
        self.invocation_id
    }

    /// The unit's `MainPID`.
    #[must_use]
    pub const fn main_pid(&self) -> u32 {
        self.main_pid
    }

    /// The mount ID and inode of the target of `/proc/<MainPID>/exe`.
    #[must_use]
    pub const fn launcher(&self) -> FdIdentity {
        self.launcher
    }

    /// The adapter's mount ID and inode beneath the verified root.
    #[must_use]
    pub const fn adapter(&self) -> FdIdentity {
        self.adapter
    }

    /// The attached root.
    #[must_use]
    pub const fn root(&self) -> RootIdentity {
        self.root
    }

    /// The bound cgroup directory.
    #[must_use]
    pub const fn cgroup(&self) -> KernelIdentity {
        self.cgroup
    }

    /// The unit's namespaces.
    #[must_use]
    pub const fn namespaces(&self) -> &NamespaceSet {
        &self.namespaces
    }

    /// The provider's namespaces, each different from the unit's.
    #[must_use]
    pub const fn provider_namespaces(&self) -> &NamespaceSet {
        &self.provider_namespaces
    }

    /// The observed FDL1 digest that `ReadyV1` bound.
    #[must_use]
    pub const fn observed_fdl1_digest(&self) -> [u8; 32] {
        self.observed_fdl1_digest
    }

    /// The `/work` mount, when ELM1 limit 9 is nonzero.
    #[must_use]
    pub const fn work(&self) -> Option<WorkMount> {
        self.work
    }

    /// The Local network readback, for a Local attempt (ADR-069 R14). The
    /// observation hands it on through [`Self::evidence_state`]; only the
    /// tests read it directly.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) const fn network(&self) -> Option<&LocalNetworkReadback> {
        self.network.as_ref()
    }

    /// A synthetic observation of the unit with `invocation_id`.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) const fn fixture(invocation_id: [u8; 16]) -> Self {
        let identity = KernelIdentity {
            device: DeviceNumber { major: 0, minor: 4 },
            inode: 4_026_532_001,
        };
        Self {
            invocation_id,
            main_pid: 4242,
            launcher: FdIdentity {
                mount_id: 303,
                inode: 12,
            },
            adapter: FdIdentity {
                mount_id: 301,
                inode: 57,
            },
            root: RootIdentity::FIXTURE,
            cgroup: KernelIdentity {
                device: DeviceNumber {
                    major: 0,
                    minor: 26,
                },
                inode: 5678,
            },
            namespaces: NamespaceSet([identity; 6]),
            provider_namespaces: NamespaceSet(
                [KernelIdentity {
                    inode: 4_026_531_835,
                    ..identity
                }; 6],
            ),
            observed_fdl1_digest: [0x88; 32],
            work: None,
            network: None,
        }
    }

    /// The KOE1 of this observation for the test attempt.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn fixture_evidence(
        &self,
    ) -> Result<KernelObservationEvidence, SandboxProviderProtocolError> {
        observation_evidence(
            crate::test_fixtures::ATTEMPT,
            crate::test_fixtures::GRANT_DIGEST,
            [3; 32],
            crate::test_fixtures::RQE1_DIGEST,
            self,
        )
    }

    /// The same observation with the `/work` mount `mount_id` of
    /// `capacity_bytes`.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) const fn with_work_for_test(mut self, mount_id: u64, capacity_bytes: u64) -> Self {
        self.work = Some(WorkMount {
            mount_id,
            capacity_bytes,
        });
        self
    }

    /// The same observation of another `MainPID`.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) const fn with_main_pid_for_test(mut self, main_pid: u32) -> Self {
        self.main_pid = main_pid;
        self
    }
}

/// One observation with the original main process's pidfd and the retained
/// `/work` handle.
#[derive(Debug)]
pub struct ObservedUnit {
    observation: KernelObservation,
    main_pidfd: Option<OwnedFd>,
    work: Option<File>,
}

impl ObservedUnit {
    /// An observation that holds no `/work` handle.
    #[cfg(test)]
    pub(crate) fn new(observation: &KernelObservation) -> Self {
        Self {
            observation: observation.clone(),
            main_pidfd: None,
            work: None,
        }
    }

    /// Observe a real payload pidfd alongside the fixture's cgroup identity.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn terminal_fixture(
        invocation: [u8; 16],
        pid: u32,
        (device, inode): (u64, u64),
    ) -> crate::test_fixtures::TestResult<Self> {
        let process = MainProcess::open(pid)?;
        let mut observation = KernelObservation::fixture(invocation).with_main_pid_for_test(pid);
        observation.cgroup = KernelIdentity::of(device, inode)?;
        Ok(Self {
            observation,
            main_pidfd: Some(process.anchor.pidfd),
            work: None,
        })
    }

    /// Keep the observed payload PID but omit its pidfd to exercise fail-closed
    /// lifecycle handling at the terminal-capture boundary.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn terminal_fixture_without_main_pidfd(
        invocation: [u8; 16],
        pid: u32,
        (device, inode): (u64, u64),
    ) -> crate::test_fixtures::TestResult<Self> {
        let mut observation = KernelObservation::fixture(invocation).with_main_pid_for_test(pid);
        observation.cgroup = KernelIdentity::of(device, inode)?;
        Ok(Self {
            observation,
            main_pidfd: None,
            work: None,
        })
    }

    /// An observation that holds `work` as its `/work` handle.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn with_work_for_test(observation: &KernelObservation, work: File) -> Self {
        Self {
            observation: observation.clone(),
            main_pidfd: None,
            work: Some(work),
        }
    }

    /// The observation.
    #[must_use]
    pub const fn observation(&self) -> &KernelObservation {
        &self.observation
    }

    /// Check exit of the original process through the pidfd opened during observation.
    ///
    /// # Errors
    /// Fails if the pidfd is unavailable or the kernel cannot report its exit state.
    pub fn main_has_exited(&self) -> Result<bool, KernelObservationError> {
        let pidfd = self
            .main_pidfd
            .as_ref()
            .ok_or(KernelObservationError::NoMainProcess)?;
        pidfd_exited(pidfd.as_fd())
    }

    /// The `/work` handle the observation opened, if a `/work` was requested.
    #[must_use]
    pub const fn work(&self) -> Option<&File> {
        self.work.as_ref()
    }

    /// Take the `/work` handle, for the terminal reading that closes it.
    pub(crate) const fn take_work(&mut self) -> Option<File> {
        self.work.take()
    }
}

/// The bound attempt cgroup, as the observation reads it.
#[derive(Clone, Copy, Debug)]
pub struct CgroupView<'a> {
    directory: BorrowedFd<'a>,
    identity: (u64, u64),
}

impl<'a> CgroupView<'a> {
    /// The held cgroup directory and its `(st_dev, st_ino)`.
    #[must_use]
    pub const fn new(directory: BorrowedFd<'a>, identity: (u64, u64)) -> Self {
        Self {
            directory,
            identity,
        }
    }

    /// The `(st_dev, st_ino)` of the bound cgroup directory.
    #[must_use]
    pub const fn identity(&self) -> (u64, u64) {
        self.identity
    }
}

/// What the provider already holds for one observation of the unit.
#[derive(Clone, Copy)]
pub struct ObservationContext<'a> {
    cgroup: CgroupView<'a>,
    root: RootIdentity,
    adapter: FdIdentity,
    observed_fdl1_digest: [u8; 32],
    work: bool,
    network: Option<(&'a (dyn NetworkReadback + Sync), Instant)>,
}

impl std::fmt::Debug for ObservationContext<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ObservationContext")
            .field("cgroup", &self.cgroup)
            .field("root", &self.root)
            .field("adapter", &self.adapter)
            .field("work", &self.work)
            .field("network", &self.network.is_some())
            .finish_non_exhaustive()
    }
}

impl<'a> ObservationContext<'a> {
    /// The context of one attempt: its bound cgroup, rechecked root, adapter,
    /// FDL1 digest, and whether a `/work` mount was requested.
    #[must_use]
    pub const fn new(
        cgroup: CgroupView<'a>,
        root: RootIdentity,
        adapter: FdIdentity,
        observed_fdl1_digest: [u8; 32],
        work: bool,
    ) -> Self {
        Self {
            cgroup,
            root,
            adapter,
            observed_fdl1_digest,
            work,
            network: None,
        }
    }

    /// Whether the observation also reads a Local network back. Only the
    /// barrier tests ask: the production observation just reads it.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) const fn reads_network(&self) -> bool {
        self.network.is_some()
    }

    /// The context of a Local attempt: the unit's observation also reads
    /// `network` back, bounded by the release `deadline` (ADR-069 R14 §3.2).
    #[must_use]
    pub const fn with_network(
        mut self,
        network: &'a (dyn NetworkReadback + Sync),
        deadline: Instant,
    ) -> Self {
        self.network = Some((network, deadline));
        self
    }
}

/// Why no kernel observation could be made (KOE1 status 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum KernelObservationError {
    /// The Local network could not be read back (ADR-069 R14 §3.2).
    #[error("the Local network could not be read back")]
    Network(#[source] ReadbackError),
    /// The manager's `MainPID` or `InvocationID` could not be read.
    #[error("the unit identity could not be read")]
    Identity,
    /// The attempt deadline passed while the manager's `MainPID` or
    /// `InvocationID` was read.
    #[error("the attempt deadline passed during the unit identity read")]
    IdentityExpired,
    /// The unit has no main process.
    #[error("the unit has no main process")]
    NoMainProcess,
    /// The manager's identity changed while the process was anchored.
    #[error("the unit identity changed during the observation")]
    IdentityChanged,
    /// `pidfd_open` or its liveness poll failed.
    #[error("the main process could not be anchored")]
    Pidfd(#[source] Errno),
    /// The pidfd reported that the main process exited.
    #[error("the main process exited during the observation")]
    Exited,
    /// `/proc/<MainPID>` could not be opened or identified.
    #[error("the process directory could not be opened")]
    ProcDirectory(#[source] Errno),
    /// The process directory is not on procfs.
    #[error("the process directory is not on procfs")]
    NotProcfs,
    /// A namespace could not be read.
    #[error("a namespace of the main process could not be read")]
    Namespace(#[source] Errno),
    /// The target of `exe` could not be identified.
    #[error("the launcher executable could not be observed")]
    Executable,
    /// The verified stop-post process could not be signalled through its pidfd.
    #[error("the stop-post helper could not be retired")]
    ControlSignal(#[source] Errno),
    /// The adapter could not be identified beneath the unit's root.
    #[error("the adapter could not be observed beneath the unit root")]
    Adapter,
    /// `cgroup.procs` could not be read.
    #[error("the bound cgroup's process list could not be read")]
    CgroupProcs,
    /// The main process is not in the bound cgroup.
    #[error("the main process is not in the bound cgroup")]
    NotInCgroup,
    /// A unit namespace is the provider's namespace of the same type.
    #[error("the unit shares a namespace with the provider")]
    SharedNamespace,
    /// The unit's network namespace holds more than `lo`, or could not be
    /// read (ADR-069 R14 N12).
    #[error("the unit network namespace could not be shown to hold only lo")]
    UnitNetwork(#[source] UnitNetworkError),
    /// A device number is out of the kernel's bounds, or a size overflowed.
    #[error("a device number or size is out of bounds")]
    Device,
    /// The `/work` mount could not be opened or read.
    #[error("the /work mount could not be read")]
    WorkRead(#[source] Errno),
    /// The `/work` handle is not a tmpfs mount root of a known capacity.
    #[error("the /work mount is not a bounded tmpfs root")]
    WorkCapacity,
    /// The observation is no valid KOE1.
    #[error("the kernel observation is not a valid KOE1")]
    Evidence(#[source] SandboxProviderProtocolError),
}

impl From<EffectiveLimitError> for KernelObservationError {
    fn from(_: EffectiveLimitError) -> Self {
        Self::WorkCapacity
    }
}

/// The procfs root and the `/work` path beneath a process directory.
#[derive(Clone, Copy)]
struct ProcPaths<'a> {
    proc: &'a str,
    work: &'a str,
}

/// The live main process: its pidfd and its procfs directory.
struct ProcessAnchor {
    pidfd: OwnedFd,
    procdir: OwnedFd,
}

impl ProcessAnchor {
    /// Steps 2 and 3: a pidfd, then `<proc>/<pid>` proved to be procfs.
    fn open(proc: &str, main_pid: u32) -> Result<Self, KernelObservationError> {
        let pid = i32::try_from(main_pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or(KernelObservationError::NoMainProcess)?;
        let pidfd = pidfd_open(pid, PidfdFlags::empty()).map_err(KernelObservationError::Pidfd)?;
        let procdir = open(format!("{proc}/{main_pid}"), DIRECTORY, Mode::empty())
            .map_err(KernelObservationError::ProcDirectory)?;
        procfs(procdir.as_fd()).map(|()| Self { pidfd, procdir })
    }

    /// Steps 5 to 8: alive, then namespaces, launcher and `/work` through the
    /// procdir, then cgroup membership, then alive again.
    fn read(
        &self,
        context: &ObservationContext<'_>,
        main_pid: u32,
        work_path: &str,
    ) -> Result<ProcessFacts, KernelObservationError> {
        let procdir = self.procdir.as_fd();
        alive(self.pidfd.as_fd())
            .and_then(|()| NamespaceSet::read_retaining(procdir))
            .and_then(|(namespaces, net)| {
                launcher(procdir).map(|launcher| (namespaces, net, launcher))
            })
            .and_then(|(namespaces, net, launcher)| {
                context
                    .work
                    .then(|| observe_work(procdir, work_path))
                    .transpose()
                    .map(|work| ProcessFacts {
                        namespaces,
                        net,
                        launcher,
                        work,
                    })
            })
            .and_then(|facts| member(context.cgroup.directory, main_pid).map(|()| facts))
            .and_then(|facts| alive(self.pidfd.as_fd()).map(|()| facts))
    }
}

/// What the anchored procdir showed of the live main process.
struct ProcessFacts {
    namespaces: NamespaceSet,
    /// The descriptor of the network namespace `namespaces` names.
    net: OwnedFd,
    launcher: FdIdentity,
    work: Option<(WorkMount, File)>,
}

/// `procdir` is trusted only on procfs.
fn procfs(procdir: BorrowedFd<'_>) -> Result<(), KernelObservationError> {
    fstatfs(procdir)
        .map_err(KernelObservationError::ProcDirectory)
        .and_then(|filesystem| {
            (filesystem.f_type == PROC_SUPER_MAGIC)
                .then_some(())
                .ok_or(KernelObservationError::NotProcfs)
        })
}

/// The pidfd has not signalled exit.
fn alive(pidfd: BorrowedFd<'_>) -> Result<(), KernelObservationError> {
    pidfd_exited(pidfd).and_then(|exited| {
        (!exited)
            .then_some(())
            .ok_or(KernelObservationError::Exited)
    })
}

fn pidfd_exited(pidfd: BorrowedFd<'_>) -> Result<bool, KernelObservationError> {
    let mut polled = [PollFd::from_borrowed_fd(pidfd, PollFlags::IN)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    poll(&mut polled, Some(&now))
        .map_err(KernelObservationError::Pidfd)
        .map(|ready| ready != 0)
}

/// One namespace: open the magic link's target, then `fstat` it.
fn namespace(
    procdir: BorrowedFd<'_>,
    name: &str,
) -> Result<KernelIdentity, KernelObservationError> {
    namespace_file(procdir, name).map(|(identity, _)| identity)
}

/// One namespace's identity and the descriptor it was read from.
fn namespace_file(
    procdir: BorrowedFd<'_>,
    name: &str,
) -> Result<(KernelIdentity, OwnedFd), KernelObservationError> {
    openat(procdir, format!("ns/{name}"), READ, Mode::empty())
        .and_then(|descriptor| fstat(&descriptor).map(|status| (status, descriptor)))
        .map_err(KernelObservationError::Namespace)
        .and_then(|(status, descriptor)| {
            KernelIdentity::of(status.st_dev, status.st_ino).map(|identity| (identity, descriptor))
        })
}

/// The mount ID and inode of the target of `exe`, as `statx` follows it.
fn launcher(procdir: BorrowedFd<'_>) -> Result<FdIdentity, KernelObservationError> {
    statx(
        procdir,
        "exe",
        AtFlags::empty(),
        StatxFlags::INO.union(StatxFlags::MNT_ID),
    )
    .ok()
    .filter(|status| StatxFlags::from_bits_retain(status.stx_mask).contains(StatxFlags::MNT_ID))
    .map(|status| FdIdentity {
        mount_id: status.stx_mnt_id,
        inode: status.stx_ino,
    })
    .ok_or(KernelObservationError::Executable)
}

/// The mount ID and inode `statx` reported, if it reported the mount ID.
fn fd_identity(mask: u32, mount_id: u64, inode: u64) -> Option<FdIdentity> {
    StatxFlags::from_bits_retain(mask)
        .contains(StatxFlags::MNT_ID)
        .then_some(FdIdentity { mount_id, inode })
}

/// The mount ID and inode of `adapter_path` beneath the target of `root`.
///
/// `root` is a magic link, so it is followed (never `NOFOLLOW`), and its
/// target is the unit's root in the unit's own mount namespace. The adapter
/// path is then resolved beneath it exactly as the launcher resolves it, so
/// the mount ID is the one the launcher sees, not the provider's.
fn adapter(
    procdir: BorrowedFd<'_>,
    adapter_path: &str,
) -> Result<FdIdentity, KernelObservationError> {
    openat(
        procdir,
        "root",
        PATH.union(OFlags::DIRECTORY),
        Mode::empty(),
    )
    .and_then(|root| {
        openat2(
            root,
            adapter_path.trim_start_matches('/'),
            PATH,
            Mode::empty(),
            ADAPTER_RESOLVE,
        )
    })
    .and_then(|adapter| {
        statx(
            adapter,
            "",
            AtFlags::EMPTY_PATH,
            StatxFlags::INO.union(StatxFlags::MNT_ID),
        )
    })
    .ok()
    .and_then(|status| fd_identity(status.stx_mask, status.stx_mnt_id, status.stx_ino))
    .ok_or(KernelObservationError::Adapter)
}

/// The adapter beneath the root of `anchor`'s process, read while `alive`
/// shows that process alive before and after.
fn adapter_of(
    anchor: &ProcessAnchor,
    adapter_path: &str,
    alive: &dyn Fn(BorrowedFd<'_>) -> Result<(), KernelObservationError>,
) -> Result<FdIdentity, KernelObservationError> {
    alive(anchor.pidfd.as_fd())
        .and_then(|()| adapter(anchor.procdir.as_fd(), adapter_path))
        .and_then(|identity| alive(anchor.pidfd.as_fd()).map(|()| identity))
}

/// The main process of a started unit, anchored by the R9 §4.4 procedure:
/// a pidfd and a `/proc/<MainPID>` directory proved to be procfs.
///
/// The release barrier reads the launcher's executable and the adapter
/// through this one anchor, so both describe the same process.
pub struct MainProcess {
    anchor: ProcessAnchor,
}

impl MainProcess {
    /// Anchor the process the manager reports as `main_pid`.
    ///
    /// # Errors
    /// A failed `pidfd_open`, or a process directory that cannot be opened
    /// or is not on procfs.
    pub fn open(main_pid: u32) -> Result<Self, KernelObservationError> {
        ProcessAnchor::open(PROC_PATHS.proc, main_pid).map(|anchor| Self { anchor })
    }

    /// The target of the process's `exe`, opened for reading.
    ///
    /// # Errors
    /// [`KernelObservationError::Executable`] when it cannot be opened.
    pub fn executable(&self) -> Result<File, KernelObservationError> {
        openat(self.anchor.procdir.as_fd(), "exe", READ, Mode::empty())
            .map(File::from)
            .map_err(|_| KernelObservationError::Executable)
    }

    /// The adapter's mount ID and inode at `adapter_path` beneath the unit's
    /// root, as `ReadyV1` binds them (owner decision 2026-11-21, #443
    /// slice 9), read while the pidfd shows the process alive.
    ///
    /// # Errors
    /// An exited process, or an adapter that cannot be identified beneath
    /// the unit's root.
    pub fn adapter(&self, adapter_path: &str) -> Result<FdIdentity, KernelObservationError> {
        adapter_of(&self.anchor, adapter_path, &alive)
    }

    /// Observe the termination-aware guest fixture after it has installed its handler.
    #[cfg(all(
        feature = "test-support",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn catches_termination(&self) -> std::io::Result<bool> {
        let procdir = self.anchor.procdir.as_fd();
        while_alive(
            self.anchor.pidfd.as_fd(),
            || open_proc(procdir, "status", READ).and_then(sigterm_caught),
            std::io::Error::other,
        )
    }

    /// Read a qualification helper's stdio identities while its pidfd stays live.
    #[cfg(all(
        feature = "test-support",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn qualification_stdio(&self) -> std::io::Result<[std::fs::Metadata; 3]> {
        let procdir = self.anchor.procdir.as_fd();
        // O_PATH observes the target inode without creating a new pipe writer.
        let metadata = |path| {
            open_proc(procdir, path, OFlags::PATH.union(OFlags::CLOEXEC))
                .and_then(|file| file.metadata())
        };
        while_alive(
            self.anchor.pidfd.as_fd(),
            || {
                let [stdin, stdout, stderr] = ["fd/0", "fd/1", "fd/2"].map(metadata);
                stdin.and_then(|stdin| {
                    stdout.and_then(|stdout| stderr.map(|stderr| [stdin, stdout, stderr]))
                })
            },
            std::io::Error::other,
        )
    }

    /// Signal a verified qualification process through its retained pidfd.
    #[cfg(all(
        feature = "test-support",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn signal_qualification_kill(&self) -> std::io::Result<()> {
        alive(self.anchor.pidfd.as_fd())
            .map_err(std::io::Error::other)
            .and_then(|()| {
                rustix::process::pidfd_send_signal(
                    &self.anchor.pidfd,
                    rustix::process::Signal::KILL,
                )
                .map_err(Into::into)
            })
    }
}

/// `read` with the process proven alive immediately before and after it.
#[cfg(feature = "test-support")]
fn while_alive<T, E>(
    pidfd: BorrowedFd<'_>,
    read: impl FnOnce() -> Result<T, E>,
    refuse: impl Fn(KernelObservationError) -> E,
) -> Result<T, E> {
    alive(pidfd).map_err(&refuse)?;
    let value = read()?;
    alive(pidfd).map_err(&refuse)?;
    Ok(value)
}

/// Open `path` beneath a process directory.
#[cfg(all(
    feature = "test-support",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn open_proc(procdir: BorrowedFd<'_>, path: &str, flags: OFlags) -> std::io::Result<File> {
    openat(procdir, path, flags, Mode::empty())
        .map(File::from)
        .map_err(std::io::Error::from)
}

/// Whether a `/proc/<pid>/status` caught `SIGTERM`.
#[cfg(all(
    feature = "test-support",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn sigterm_caught(mut status: impl Read) -> std::io::Result<bool> {
    let mut text = String::new();
    status
        .by_ref()
        .take(16_385)
        .read_to_string(&mut text)
        .and_then(|count| {
            text.lines()
                .find_map(|line| line.strip_prefix("SigCgt:"))
                .filter(|_| count <= 16_384)
                .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
                .map(|mask| mask & 0x4000 != 0)
                .ok_or_else(|| std::io::ErrorKind::InvalidData.into())
        })
}

/// The mount ID and capacity of a held `/work` handle.
fn work_mount(work: &File) -> Result<WorkMount, KernelObservationError> {
    let capacity = WorkCapacity::observe(work)?;
    statx(work, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
        .ok()
        .filter(|status| StatxFlags::from_bits_retain(status.stx_mask).contains(StatxFlags::MNT_ID))
        .map(|status| WorkMount {
            mount_id: status.stx_mnt_id,
            capacity_bytes: capacity.bytes(),
        })
        .ok_or(KernelObservationError::WorkCapacity)
}

/// Open `path` beneath `base` as a directory and observe it as `/work`.
fn observe_work(
    base: BorrowedFd<'_>,
    path: &str,
) -> Result<(WorkMount, File), KernelObservationError> {
    let work = openat(base, path, DIRECTORY, Mode::empty())
        .map(File::from)
        .map_err(KernelObservationError::WorkRead)?;
    work_mount(&work).map(|mount| (mount, work))
}

/// Whether the held cgroup directory lists `main_pid` in `cgroup.procs`.
fn member(cgroup: BorrowedFd<'_>, main_pid: u32) -> Result<(), KernelObservationError> {
    let mut listed = String::new();
    openat(cgroup, "cgroup.procs", READ, Mode::empty())
        .map(File::from)
        .ok()
        .and_then(|procs| {
            procs
                .take(MAX_PROCS_BYTES + 1)
                .read_to_string(&mut listed)
                .ok()
        })
        .filter(|&read| read as u64 <= MAX_PROCS_BYTES)
        .ok_or(KernelObservationError::CgroupProcs)?;
    let main_pid = main_pid.to_string();
    listed
        .lines()
        .any(|line| line == main_pid)
        .then_some(())
        .ok_or(KernelObservationError::NotInCgroup)
}

/// Derive the kernel observation of the unit by the R9 §4.4 procedure.
///
/// `network` checks that the unit's network namespace holds only `lo` (R14
/// N12), on the descriptor read with the namespace identities.
///
/// `unit` reads the manager's `MainPID` and `InvocationID`; it is called
/// before the process is anchored and again after. Every per-process fact is
/// read through the anchored procfs directory while the pidfd shows the
/// process alive, so none can describe a later process with a reused PID.
///
/// # Errors
/// Any failed step; the observation is then unavailable.
fn observe_unit(
    unit: &dyn Fn() -> Result<(u32, [u8; 16]), KernelObservationError>,
    context: &ObservationContext<'_>,
    provider: &ProviderNamespaces,
    network: &dyn UnitNetworkCheck,
) -> Result<ObservedUnit, KernelObservationError> {
    observe_unit_in(PROC_PATHS, unit, context, provider, network)
}

/// The unit shares no namespace with the provider, and its network
/// namespace holds only `lo` (ADR-069 R14 N12). The check runs only on a
/// namespace the provider does not share.
fn require_isolated(
    facts: &ProcessFacts,
    provider: &NamespaceSet,
    network: &dyn UnitNetworkCheck,
) -> Result<(), KernelObservationError> {
    facts
        .namespaces
        .isolated_from(provider)
        .then_some(())
        .ok_or(KernelObservationError::SharedNamespace)?;
    network
        .check(facts.net.as_fd())
        .map_err(KernelObservationError::UnitNetwork)
}

fn observe_unit_in(
    paths: ProcPaths<'_>,
    unit: &dyn Fn() -> Result<(u32, [u8; 16]), KernelObservationError>,
    context: &ObservationContext<'_>,
    provider: &ProviderNamespaces,
    network: &dyn UnitNetworkCheck,
) -> Result<ObservedUnit, KernelObservationError> {
    let identity = unit()?;
    let (main_pid, invocation_id) = identity;
    let anchor = ProcessAnchor::open(paths.proc, main_pid)?;
    let again = unit()?;
    (again == identity)
        .then_some(())
        .ok_or(KernelObservationError::IdentityChanged)?;
    let facts = anchor.read(context, main_pid, paths.work)?;
    let provider_namespaces = *provider.namespaces();
    let readback = require_isolated(&facts, provider.namespaces(), network)
        .and_then(|()| read_network(context))?;
    let (device, inode) = context.cgroup.identity;
    let cgroup = KernelIdentity::of(device, inode)?;
    let (work, handle) = facts
        .work
        .map_or((None, None), |(mount, file)| (Some(mount), Some(file)));
    Ok(ObservedUnit {
        observation: KernelObservation {
            invocation_id,
            main_pid,
            launcher: facts.launcher,
            adapter: context.adapter,
            root: context.root,
            cgroup,
            namespaces: facts.namespaces,
            provider_namespaces,
            observed_fdl1_digest: context.observed_fdl1_digest,
            work,
            network: readback,
        },
        main_pidfd: Some(anchor.pidfd),
        work: handle,
    })
}

/// The Local network readback of a Local attempt (R14 §3.2); `None` for every
/// other mode.
fn read_network(
    context: &ObservationContext<'_>,
) -> Result<Option<LocalNetworkReadback>, KernelObservationError> {
    context
        .network
        .map(|(network, deadline)| network.readback(deadline))
        .transpose()
        .map_err(KernelObservationError::Network)
}

/// The attempt's KOE1 for a frozen `observation`, made once the `ReadyV1`
/// whose digest is `ready1_digest` was accepted (ADR-069 R9 §4.4, status 0).
/// It binds the attempt's RQE1 by its digest.
///
/// # Errors
/// Any R9 rule the record fails.
pub fn observation_evidence(
    attempt_id: [u8; 16],
    agr1_digest: [u8; 32],
    ready1_digest: [u8; 32],
    requested_configuration_evidence: [u8; 32],
    observation: &KernelObservation,
) -> Result<KernelObservationEvidence, SandboxProviderProtocolError> {
    KernelObservationEvidence::new(&KernelObservationEvidenceFields {
        attempt_id,
        agr1_digest,
        status: KernelObservationStatus::Observed {
            ready1_digest,
            observation: Box::new(observation.evidence_state()),
        },
        requested_configuration_evidence,
    })
}

impl DeviceNumber {
    const fn evidence(self) -> EvidenceDevice {
        EvidenceDevice {
            major: self.major,
            minor: self.minor,
        }
    }
}

impl KernelIdentity {
    pub(crate) const fn namespace(self) -> NamespaceIdentity {
        NamespaceIdentity {
            major: self.device.major,
            minor: self.device.minor,
            inode: self.inode,
        }
    }
}

impl BlockDevice {
    const fn evidence(self) -> BlockIdentity {
        BlockIdentity {
            device: self.device.evidence(),
            diskseq: self.diskseq.get(),
        }
    }
}

impl KernelObservation {
    /// The KOE1 `kernel-observation` of this observation.
    #[must_use]
    pub fn evidence_state(&self) -> ObservedKernelState {
        ObservedKernelState {
            invocation_id: self.invocation_id,
            main_pid: self.main_pid,
            launcher: self.launcher,
            adapter: self.adapter,
            root_mount: RootMount {
                mount_id: self.root.mount_id,
                device: self.root.mapper.device.evidence(),
            },
            root_mapper: self.root.mapper.evidence(),
            root_loop: self.root.loop_device.evidence(),
            cgroup: CgroupIdentity {
                major: self.cgroup.device.major,
                minor: self.cgroup.device.minor,
                inode: self.cgroup.inode,
            },
            namespaces: self.namespaces.0.map(KernelIdentity::namespace),
            provider_namespaces: self.provider_namespaces.0.map(KernelIdentity::namespace),
            observed_fdl1_digest: self.observed_fdl1_digest,
            work: self.work.map(|work| WorkMountFacts {
                mount_id: work.mount_id,
                capacity_bytes: work.capacity_bytes,
            }),
            network_readback: self.network.clone(),
        }
    }
}

/// The production [`ObservedReadback`]: the R9 §4.4 procedure over procfs,
/// against the provider's namespaces retained at startup.
pub struct KernelObservedReadback<N> {
    provider: ProviderNamespaces,
    network: N,
}

impl<N> KernelObservedReadback<N> {
    /// The readback for one runtime, whose namespaces are `provider` and
    /// whose units' network namespaces `network` checks.
    #[must_use]
    pub const fn new(provider: ProviderNamespaces, network: N) -> Self {
        Self { provider, network }
    }
}

impl<N: UnitNetworkCheck> ObservedReadback for KernelObservedReadback<N> {
    fn observe(
        &self,
        unit: &dyn Fn() -> Result<(u32, [u8; 16]), KernelObservationError>,
        context: &ObservationContext<'_>,
    ) -> Result<ObservedUnit, ObservedReadbackUnavailable> {
        observe_unit(unit, context, &self.provider, &self.network)
            .map_err(ObservedReadbackUnavailable::from)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
