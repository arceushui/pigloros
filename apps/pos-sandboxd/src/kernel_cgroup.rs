//! Kernel observations and escalation for one manager-bound attempt cgroup.

use std::fs::{File, Metadata};
use std::io::Read;
use std::num::NonZeroU32;
use std::os::unix::fs::{FileExt, MetadataExt};

use rustix::fs::{fstatfs, openat2, Mode, OFlags, ResolveFlags, CWD};
use rustix::io::Errno;
use rustix::time::{clock_gettime, ClockId};
use zbus::OwnedObjectPath;

use crate::{CgroupRoot, TransientServiceUnitName};

mod effective_limits;
mod kill;
mod limit_events;
#[cfg(target_os = "linux")]
mod shutdown;
#[cfg(target_os = "linux")]
pub use shutdown::{AttemptShutdownDeadlines, AttemptShutdownError};

pub use effective_limits::{
    EffectiveCgroupLimits, EffectiveKernelLimit, EffectiveLimitError, EffectiveLimitMismatch,
    EffectiveLimitSource, EffectiveLimitVerdict, WorkCapacity,
};
pub use limit_events::{
    AttemptLimitEventCounter, AttemptLimitEventDelta, AttemptLimitEventSnapshot,
    AttemptLimitEventSource,
};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
const MAX_CONTROL_GROUP_BYTES: usize = 4096;
const MAX_EVENTS_BYTES: usize = 4096;
const RESOLVE_CHILD: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

/// Failure to bind or independently observe the exact attempt cgroup.
#[derive(Debug, thiserror::Error)]
pub enum AttemptCgroupError {
    /// The manager returned no bounded normalized non-root cgroup path.
    #[error("systemd returned an invalid attempt cgroup path")]
    InvalidPath,
    /// The fixed unified hierarchy could not be opened without following links.
    #[error("failed to open the fixed cgroup v2 mount")]
    RootOpen(#[source] Errno),
    /// The fixed hierarchy could not be identified.
    #[error("failed to identify the fixed cgroup mount")]
    RootFilesystem(#[source] Errno),
    /// The fixed hierarchy is not cgroup v2.
    #[error("the fixed cgroup mount is not cgroup v2")]
    WrongFilesystem,
    /// The exact manager-reported cgroup directory could not be opened safely.
    #[error("failed to open the exact attempt cgroup")]
    PathOpen(#[source] Errno),
    /// The kernel events file could not be opened safely.
    #[error("failed to open attempt cgroup.events")]
    EventsOpen(#[source] Errno),
    /// The cgroup directory identity could not be read.
    #[error("failed to identify the exact attempt cgroup")]
    Metadata(#[source] std::io::Error),
    /// The retained kernel events file could not be read.
    #[error("failed to read attempt cgroup.events")]
    EventsRead(#[source] std::io::Error),
    /// The events file exceeded its closed read bound.
    #[error("attempt cgroup.events exceeded the read bound")]
    EventsTooLong,
    /// The events file lacks one unambiguous canonical populated value.
    #[error("attempt cgroup.events has no unambiguous populated value")]
    MalformedEvents,
    /// The bound cgroup path is missing, so no kill command was issued.
    #[error("the bound attempt cgroup is missing; kill was not issued")]
    KillTargetMissing,
    /// The kill control could not be opened beneath the retained directory.
    #[error("failed to open the exact attempt cgroup.kill")]
    KillOpen(#[source] Errno),
    /// The kernel did not accept the complete kill command.
    #[error("failed to write the attempt cgroup.kill command")]
    KillWrite(#[source] std::io::Error),
    /// The exact original cgroup still contains a process in its subtree.
    #[error("the attempt cgroup remains populated")]
    StillPopulated,
    /// The manager-reported path was rebound to a different cgroup.
    #[error("the attempt cgroup path was replaced")]
    PathReused,
    /// A missing path did not prove that the retained cgroup itself was deleted.
    #[error("the attempt cgroup path disappeared without proven deletion")]
    DeletionUnproven,
    /// The verified control process was absent or was not alone in the cgroup.
    #[error("the control process is not the sole process in the original cgroup")]
    ControlProcessNotAlone,
    /// A source could not be opened beneath the retained cgroup.
    #[error("failed to open attempt cgroup source {property}")]
    CgroupSourceOpen {
        property: &'static str,
        #[source]
        error: Errno,
    },
    /// A cgroup source could not be read completely.
    #[error("failed to read attempt cgroup source {property}")]
    CgroupSourceRead {
        property: &'static str,
        #[source]
        error: std::io::Error,
    },
    /// A cgroup source exceeded the closed read bound.
    #[error("attempt cgroup source {property} exceeded the read bound")]
    CgroupSourceTooLong { property: &'static str },
    /// A source had malformed, duplicate, or missing required counters.
    #[error("attempt cgroup source {property} was malformed")]
    CgroupSourceMalformed { property: &'static str },
    /// Two snapshots did not refer to the exact same bound attempt cgroup.
    #[error("attempt cgroup limit-event snapshots have different identities")]
    LimitEventIdentityMismatch,
    /// A later snapshot carried an earlier monotonic observation time.
    #[error("attempt cgroup limit-event observation time moved backwards")]
    LimitEventTimeReversed,
    /// A kernel event counter decreased between the two snapshots.
    #[error("attempt cgroup limit-event counter {counter:?} decreased")]
    LimitEventCounterDecreased { counter: AttemptLimitEventCounter },
}

impl CgroupRoot {
    pub(crate) fn system() -> Result<Self, AttemptCgroupError> {
        Self::open_path(CGROUP_ROOT)
    }

    fn open_path(path: &str) -> Result<Self, AttemptCgroupError> {
        let root = openat2(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map(File::from)
        .map_err(AttemptCgroupError::RootOpen)?;
        Self::verify(root)
    }

    fn verify(root: File) -> Result<Self, AttemptCgroupError> {
        Self::verify_with(root, |file| fstatfs(file))
    }

    fn verify_with(
        root: File,
        inspect: impl FnOnce(&File) -> Result<rustix::fs::StatFs, Errno>,
    ) -> Result<Self, AttemptCgroupError> {
        let filesystem = inspect(&root).map_err(AttemptCgroupError::RootFilesystem)?;
        if u64::try_from(filesystem.f_type).ok() != Some(CGROUP2_SUPER_MAGIC) {
            return Err(AttemptCgroupError::WrongFilesystem);
        }
        Ok(Self(root))
    }

    #[cfg(test)]
    pub(crate) const fn for_test(root: File) -> Self {
        Self(root)
    }

    /// Whether the cgroup `control_group` still exists beneath this mount.
    ///
    /// The path is resolved beneath the retained root without symlinks.
    /// Absence is exactly `ENOENT`.
    ///
    /// # Errors
    /// Rejects an invalid path and any other open failure.
    #[cfg(target_os = "linux")]
    pub(crate) fn contains(&self, control_group: &str) -> Result<bool, AttemptCgroupError> {
        let relative = relative_cgroup_path(control_group)?;
        match openat2(
            &self.0,
            relative,
            OFlags::RDONLY
                .union(OFlags::DIRECTORY)
                .union(OFlags::CLOEXEC),
            Mode::empty(),
            RESOLVE_CHILD,
        ) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(AttemptCgroupError::PathOpen(error)),
        }
    }
}

/// Why the exact bound cgroup is known to contain no live processes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptCgroupEmptyBasis {
    /// The retained kernel cgroup.events reported populated=0.
    Events,
    /// The exact bound cgroup was removed: its link count is zero, or on kernfs
    /// the retained events descriptor reports `ENODEV`. The kernel refuses to
    /// remove a populated cgroup (`EBUSY`), so deletion implies emptiness.
    Deleted,
}

/// Read-only process-emptiness evidence, never full attempt cleanup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptCgroupEmptyObservation {
    identity: BoundCgroupIdentity,
    basis: AttemptCgroupEmptyBasis,
    raw_events: Option<Vec<u8>>,
    monotonic_seconds: i64,
    monotonic_nanoseconds: i64,
}

impl AttemptCgroupEmptyObservation {
    /// Return the exact deterministic unit name.
    #[must_use]
    pub const fn unit_name(&self) -> &TransientServiceUnitName {
        &self.identity.unit_name
    }

    /// Return the exact systemd object path bound before termination.
    #[must_use]
    pub fn unit_path(&self) -> &str {
        self.identity.unit_path.as_str()
    }

    /// Return the manager-reported cgroup path, not a locally inferred path.
    #[must_use]
    pub fn control_group(&self) -> &str {
        &self.identity.control_group
    }

    /// Return the device and inode of the cgroup opened before termination.
    #[must_use]
    pub const fn cgroup_identity(&self) -> (u64, u64) {
        (self.identity.device, self.identity.inode)
    }

    /// Distinguish a kernel populated=0 read from deletion of the bound path.
    #[must_use]
    pub const fn basis(&self) -> AttemptCgroupEmptyBasis {
        self.basis
    }

    /// Return the exact retained cgroup.events bytes when that file proved emptiness.
    #[must_use]
    pub fn raw_events(&self) -> Option<&[u8]> {
        self.raw_events.as_deref()
    }

    /// Return the `CLOCK_MONOTONIC` observation time as seconds and nanoseconds.
    #[must_use]
    pub const fn observed_monotonic(&self) -> (i64, i64) {
        (self.monotonic_seconds, self.monotonic_nanoseconds)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct BoundCgroupIdentity {
    unit_name: TransientServiceUnitName,
    unit_path: OwnedObjectPath,
    control_group: String,
    device: u64,
    inode: u64,
}

#[cfg(test)]
impl BoundCgroupIdentity {
    /// The cgroup `(device, inode)` of a fixed test unit.
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn for_test(
        (device, inode): (u64, u64),
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self {
            unit_name: TransientServiceUnitName::from_attempt_id([1; 16])?,
            unit_path: OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/attempt")?,
            control_group: "/system.slice/attempt.service".to_owned(),
            device,
            inode,
        })
    }
}

enum BoundCgroupPath {
    Present,
    Missing { retained_unlinked: bool },
}

/// A retained descriptor-bound attempt cgroup for observation and escalation.
///
/// Neither possession nor a successful kill command proves completed cleanup.
#[derive(Debug)]
pub struct BoundAttemptCgroup {
    root: CgroupRoot,
    directory: File,
    events: File,
    identity: BoundCgroupIdentity,
    invocation: Option<[u8; 16]>,
}

/// Read one byte of the retained events file at offset zero.
fn probe_retained_events(events: &File) -> std::io::Result<()> {
    events.read_at(&mut [0_u8; 1], 0).map(|_| ())
}

/// Read the retained events file from its start, at most one byte past the limit.
fn read_retained_events(events: &File) -> std::io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    RetainedEvents { events, offset: 0 }
        .take((MAX_EVENTS_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    Ok(raw)
}

struct RetainedEvents<'a> {
    events: &'a File,
    offset: u64,
}

impl Read for RetainedEvents<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.events.read_at(buffer, self.offset)?;
        self.offset += count as u64;
        Ok(count)
    }
}

/// Whether `error` is kernfs's answer for a node that was removed: `ENODEV`.
///
/// The proof assumes that the retained descriptor belongs to the verified cgroup2 mount (the open
/// checks it with `fstatfs`): the same errno could also come from a descriptor of a superblock that
/// was killed or unmounted, which is not this cgroup's removal.
fn removed_node(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(Errno::NODEV.raw_os_error())
}

/// A populated cgroup is refused; an empty one is observed through its raw events.
fn events_basis(
    raw: Vec<u8>,
) -> Result<(AttemptCgroupEmptyBasis, Option<Vec<u8>>), AttemptCgroupError> {
    if parse_populated(&raw)? {
        Err(AttemptCgroupError::StillPopulated)
    } else {
        Ok((AttemptCgroupEmptyBasis::Events, Some(raw)))
    }
}

impl BoundAttemptCgroup {
    /// Duplicate only this binding for bounded observation work. The observer
    /// uses checked directory-relative reads and never moves the events offset.
    pub(crate) fn retain_for_observation(&self) -> Result<Self, AttemptCgroupError> {
        self.retain_with(File::try_clone)
    }

    fn retain_with(
        &self,
        clone: impl Fn(&File) -> std::io::Result<File>,
    ) -> Result<Self, AttemptCgroupError> {
        let duplicate = |file: &File| clone(file).map_err(AttemptCgroupError::Metadata);
        Ok(Self {
            root: CgroupRoot(duplicate(&self.root.0)?),
            directory: duplicate(&self.directory)?,
            events: duplicate(&self.events)?,
            identity: self.identity.clone(),
            invocation: self.invocation,
        })
    }

    pub(crate) fn open(
        root: CgroupRoot,
        unit_name: TransientServiceUnitName,
        unit_path: OwnedObjectPath,
        control_group: String,
    ) -> Result<Self, AttemptCgroupError> {
        Self::open_with_metadata(root, unit_name, unit_path, control_group, File::metadata)
    }

    fn open_with_metadata(
        root: CgroupRoot,
        unit_name: TransientServiceUnitName,
        unit_path: OwnedObjectPath,
        control_group: String,
        read_metadata: impl FnOnce(&File) -> std::io::Result<Metadata>,
    ) -> Result<Self, AttemptCgroupError> {
        let relative = relative_cgroup_path(&control_group)?;
        let directory = openat2(
            &root.0,
            relative,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_CHILD,
        )
        .map(File::from)
        .map_err(AttemptCgroupError::PathOpen)?;
        let metadata = read_metadata(&directory).map_err(AttemptCgroupError::Metadata)?;
        let events = openat2(
            &directory,
            "cgroup.events",
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            RESOLVE_CHILD,
        )
        .map(File::from)
        .map_err(AttemptCgroupError::EventsOpen)?;
        let bound = Self {
            root,
            directory,
            events,
            invocation: None,
            identity: BoundCgroupIdentity {
                unit_name,
                unit_path,
                control_group,
                device: metadata.dev(),
                inode: metadata.ino(),
            },
        };
        let initial = bound.read_events(read_retained_events)?;
        parse_populated(&initial)?;
        Ok(bound)
    }

    /// Return the exact manager-reported cgroup path retained before termination.
    #[must_use]
    pub fn control_group(&self) -> &str {
        &self.identity.control_group
    }

    /// Record the unit's `InvocationID`, read once the cgroup was bound.
    #[must_use]
    pub(crate) const fn invoked(mut self, invocation: [u8; 16]) -> Self {
        self.invocation = Some(invocation);
        self
    }

    /// The `InvocationID` of the unit whose cgroup this is (TME1 `unit`,
    /// ADR-069 R9 §4.6.3); `None` until the transport recorded it.
    #[must_use]
    pub const fn invocation_id(&self) -> Option<[u8; 16]> {
        self.invocation
    }

    fn inspect_path_with_metadata(
        &self,
        mut read_metadata: impl FnMut(&File) -> std::io::Result<Metadata>,
    ) -> Result<BoundCgroupPath, AttemptCgroupError> {
        let retained = read_metadata(&self.directory).map_err(AttemptCgroupError::Metadata)?;
        if retained.dev() != self.identity.device || retained.ino() != self.identity.inode {
            return Err(AttemptCgroupError::PathReused);
        }
        let relative = relative_cgroup_path(&self.identity.control_group)?;
        match openat2(
            &self.root.0,
            relative,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            RESOLVE_CHILD,
        ) {
            Err(Errno::NOENT) => Ok(BoundCgroupPath::Missing {
                retained_unlinked: retained.nlink() == 0,
            }),
            Err(error) => Err(AttemptCgroupError::PathOpen(error)),
            Ok(current) => {
                let metadata =
                    read_metadata(&File::from(current)).map_err(AttemptCgroupError::Metadata)?;
                if metadata.dev() != self.identity.device || metadata.ino() != self.identity.inode {
                    return Err(AttemptCgroupError::PathReused);
                }
                Ok(BoundCgroupPath::Present)
            }
        }
    }

    /// Return a process-empty observation for only this bound cgroup.
    ///
    /// Success does not prove unit absence or cleanup of mounts, namespaces,
    /// network resources, image mappings, or temporary files.
    ///
    /// # Errors
    /// Rejects a populated, malformed, unreadable, or identity-replaced cgroup.
    pub fn observe_empty(&mut self) -> Result<AttemptCgroupEmptyObservation, AttemptCgroupError> {
        self.observe_empty_with(File::metadata, probe_retained_events, read_retained_events)
    }

    /// `probe_events` reads the retained `cgroup.events` descriptor once the
    /// path is missing. kernfs keeps a removed directory's link count, so
    /// only `ENODEV` from that descriptor proves removal there; a renamed
    /// live cgroup still reads, and every other outcome stays unproven. A cgroup that was
    /// removed between the path check and the events read answers `ENODEV` to `read_events` the
    /// same way.
    fn observe_empty_with(
        &self,
        read_metadata: impl FnMut(&File) -> std::io::Result<Metadata>,
        probe_events: impl FnOnce(&File) -> std::io::Result<()>,
        read_events: impl FnOnce(&File) -> std::io::Result<Vec<u8>>,
    ) -> Result<AttemptCgroupEmptyObservation, AttemptCgroupError> {
        let basis_and_raw = match self.inspect_path_with_metadata(read_metadata)? {
            BoundCgroupPath::Missing {
                retained_unlinked: true,
            } => (AttemptCgroupEmptyBasis::Deleted, None),
            BoundCgroupPath::Missing {
                retained_unlinked: false,
            } => match probe_events(&self.events) {
                Err(error) if removed_node(&error) => (AttemptCgroupEmptyBasis::Deleted, None),
                _ => return Err(AttemptCgroupError::DeletionUnproven),
            },
            BoundCgroupPath::Present => self.present_basis(read_events)?,
        };
        let observed = clock_gettime(ClockId::Monotonic);
        Ok(AttemptCgroupEmptyObservation {
            identity: self.identity.clone(),
            basis: basis_and_raw.0,
            raw_events: basis_and_raw.1,
            monotonic_seconds: observed.tv_sec,
            monotonic_nanoseconds: observed.tv_nsec,
        })
    }

    /// The basis of a cgroup whose path is still present: the events file says it is empty, or the
    /// read finds the cgroup removed meanwhile (`ENODEV`, see [`removed_node`] for what that
    /// assumes of the retained descriptor).
    fn present_basis(
        &self,
        read_events: impl FnOnce(&File) -> std::io::Result<Vec<u8>>,
    ) -> Result<(AttemptCgroupEmptyBasis, Option<Vec<u8>>), AttemptCgroupError> {
        match self.read_events(read_events) {
            Err(AttemptCgroupError::EventsRead(error)) if removed_node(&error) => {
                Ok((AttemptCgroupEmptyBasis::Deleted, None))
            }
            read => events_basis(read?),
        }
    }

    fn read_events(
        &self,
        read: impl FnOnce(&File) -> std::io::Result<Vec<u8>>,
    ) -> Result<Vec<u8>, AttemptCgroupError> {
        let raw = read(&self.events).map_err(AttemptCgroupError::EventsRead)?;
        if raw.len() > MAX_EVENTS_BYTES {
            return Err(AttemptCgroupError::EventsTooLong);
        }
        Ok(raw)
    }
}

#[cfg(target_os = "linux")]
impl crate::UnitCgroup for BoundAttemptCgroup {
    type Error = AttemptCgroupError;

    fn is_empty_except(&mut self, held: Option<NonZeroU32>) -> Result<bool, AttemptCgroupError> {
        match held {
            Some(held) => self.is_empty_except_process(held),
            None => match self.observe_empty() {
                Ok(_observation) => Ok(true),
                Err(AttemptCgroupError::StillPopulated) => Ok(false),
                Err(error) => Err(error),
            },
        }
    }

    fn kill_except(&mut self, held: Option<NonZeroU32>) -> Result<(), AttemptCgroupError> {
        held.map_or_else(
            || Self::kill_all(self),
            |held| self.kill_other_processes(held),
        )
    }

    fn identity(&self) -> (u64, u64) {
        (self.identity.device, self.identity.inode)
    }

    fn directory(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.directory)
    }
}

fn relative_cgroup_path(path: &str) -> Result<&str, AttemptCgroupError> {
    if path.len() < 2
        || path.len() >= MAX_CONTROL_GROUP_BYTES
        || !path.starts_with('/')
        || path.as_bytes().contains(&0)
        || path
            .split('/')
            .skip(1)
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(AttemptCgroupError::InvalidPath);
    }
    Ok(&path[1..])
}

fn parse_populated(raw: &[u8]) -> Result<bool, AttemptCgroupError> {
    let text = std::str::from_utf8(raw).map_err(|_| AttemptCgroupError::MalformedEvents)?;
    let mut populated = None;
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let key = fields.next().ok_or(AttemptCgroupError::MalformedEvents)?;
        let value = fields.next().ok_or(AttemptCgroupError::MalformedEvents)?;
        if fields.next().is_some() {
            return Err(AttemptCgroupError::MalformedEvents);
        }
        if key == "populated" {
            if populated.is_some() {
                return Err(AttemptCgroupError::MalformedEvents);
            }
            populated = Some(match value {
                "0" => false,
                "1" => true,
                _ => return Err(AttemptCgroupError::MalformedEvents),
            });
        }
    }
    populated.ok_or(AttemptCgroupError::MalformedEvents)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::error::Error;
    use std::fs;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn populated_parser_requires_one_bounded_binary_value() {
        assert_eq!(
            parse_populated(b"populated 0\nfrozen 1\n").ok(),
            Some(false)
        );
        assert_eq!(parse_populated(b"frozen 0\npopulated 1\n").ok(), Some(true));
        for malformed in [
            b"".as_slice(),
            b"\n".as_slice(),
            b"frozen 0\n".as_slice(),
            b"populated 2\n".as_slice(),
            b"populated 0\npopulated 1\n".as_slice(),
            b"populated\n".as_slice(),
            b"populated 0 extra\n".as_slice(),
            b"\xff".as_slice(),
        ] {
            assert!(matches!(
                parse_populated(malformed),
                Err(AttemptCgroupError::MalformedEvents)
            ));
        }
    }

    #[test]
    fn manager_path_must_be_bounded_normalized_and_non_root() {
        assert_eq!(
            relative_cgroup_path("/system.slice/test.service").ok(),
            Some("system.slice/test.service")
        );
        for path in [
            "", "/", "relative", "/a//b", "/a/./b", "/a/../b", "/a/", "/a\0b",
        ] {
            assert!(matches!(
                relative_cgroup_path(path),
                Err(AttemptCgroupError::InvalidPath)
            ));
        }
        assert!(matches!(
            relative_cgroup_path(&format!("/{}", "x".repeat(MAX_CONTROL_GROUP_BYTES))),
            Err(AttemptCgroupError::InvalidPath)
        ));
    }

    #[test]
    fn wrong_mount_type_rejects_before_binding() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let error = CgroupRoot::verify(File::open(temporary.path())?).err();
        assert!(matches!(error, Some(AttemptCgroupError::WrongFilesystem)));
        let error =
            CgroupRoot::verify_with(File::open(temporary.path())?, |_| Err(Errno::BADF)).err();
        assert!(matches!(error, Some(AttemptCgroupError::RootFilesystem(_))));
        Ok(())
    }

    #[test]
    fn fixed_mount_opens_and_missing_root_fails_closed() -> Result<(), Box<dyn Error>> {
        CgroupRoot::system()?;
        let temporary = tempfile::tempdir()?;
        let missing = temporary.path().join("missing-cgroup-root");
        let error = CgroupRoot::open_path(missing.to_str().ok_or("non-UTF-8 path")?).err();
        assert!(matches!(error, Some(AttemptCgroupError::RootOpen(_))));
        Ok(())
    }

    #[test]
    fn retained_handle_distinguishes_populated_empty_and_deleted() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let relative = "system.slice/test.service";
        let directory = temporary.path().join(relative);
        fs::create_dir_all(&directory)?;
        let events = directory.join("cgroup.events");
        fs::write(&events, b"populated 1\nfrozen 0\n")?;
        let mut bound = BoundAttemptCgroup::open(
            CgroupRoot::for_test(File::open(temporary.path())?),
            TransientServiceUnitName::from_attempt_id([1; 16])?,
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/test")?,
            format!("/{relative}"),
        )?;
        assert_eq!(bound.control_group(), "/system.slice/test.service");
        assert!(matches!(
            bound.observe_empty(),
            Err(AttemptCgroupError::StillPopulated)
        ));
        fs::write(&events, b"populated 0\nfrozen 0\n")?;
        let empty = bound.observe_empty()?;
        assert_eq!(empty.basis(), AttemptCgroupEmptyBasis::Events);
        assert_eq!(
            empty.raw_events(),
            Some(b"populated 0\nfrozen 0\n".as_slice())
        );
        assert_eq!(empty.control_group(), "/system.slice/test.service");
        assert_eq!(empty.unit_path(), "/org/freedesktop/systemd1/unit/test");
        assert!(empty.observed_monotonic().0 >= 0);
        let original_identity = empty.cgroup_identity();
        // Fault injection models an I/O failure on the retained events handle.
        bound.events = File::open(&directory)?;
        assert!(matches!(
            bound.observe_empty(),
            Err(AttemptCgroupError::EventsRead(_))
        ));
        let (socket, _peer) = UnixStream::pair()?;
        bound.events = File::from(OwnedFd::from(socket));
        assert!(matches!(
            bound.observe_empty(),
            Err(AttemptCgroupError::EventsRead(_))
        ));
        fs::remove_file(events)?;
        fs::remove_dir(&directory)?;
        let deleted = bound.observe_empty()?;
        assert_eq!(deleted.basis(), AttemptCgroupEmptyBasis::Deleted);
        assert_eq!(deleted.raw_events(), None);
        assert_eq!(deleted.cgroup_identity(), original_identity);
        Ok(())
    }

    #[test]
    fn every_retained_handle_must_duplicate() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let relative = "system.slice/test.service";
        let directory = temporary.path().join(relative);
        fs::create_dir_all(&directory)?;
        fs::write(directory.join("cgroup.events"), b"populated 1\n")?;
        let bound = BoundAttemptCgroup::open(
            CgroupRoot::for_test(File::open(temporary.path())?),
            TransientServiceUnitName::from_attempt_id([1; 16])?,
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/test")?,
            format!("/{relative}"),
        )?;
        let retained = bound.retain_for_observation()?;
        assert_eq!(retained.identity, bound.identity);
        for failing in 0..3 {
            let calls = std::cell::Cell::new(0);
            let result = bound.retain_with(|file| {
                calls.set(calls.get() + 1);
                if calls.get() == failing + 1 {
                    Err(std::io::Error::other("no descriptor"))
                } else {
                    file.try_clone()
                }
            });
            assert!(matches!(result, Err(AttemptCgroupError::Metadata(_))));
            assert_eq!(calls.get(), failing + 1);
        }
        Ok(())
    }

    #[test]
    fn path_replacement_cannot_prove_original_cgroup_empty() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let parent = temporary.path().join("system.slice");
        let directory = parent.join("test.service");
        fs::create_dir_all(&directory)?;
        fs::write(directory.join("cgroup.events"), b"populated 1\n")?;
        let mut bound = BoundAttemptCgroup::open(
            CgroupRoot::for_test(File::open(temporary.path())?),
            TransientServiceUnitName::from_attempt_id([2; 16])?,
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/test")?,
            "/system.slice/test.service".to_owned(),
        )?;
        let original_device = bound.identity.device;
        bound.identity.device = original_device.wrapping_add(1);
        assert!(matches!(
            bound.observe_empty(),
            Err(AttemptCgroupError::PathReused)
        ));
        bound.identity.device = original_device;
        bound.identity.control_group = "/".to_owned();
        assert!(matches!(
            bound.observe_empty(),
            Err(AttemptCgroupError::InvalidPath)
        ));
        bound.identity.control_group = "/system.slice/test.service".to_owned();
        fs::rename(&directory, parent.join("moved.service"))?;
        assert!(matches!(
            bound.observe_empty(),
            Err(AttemptCgroupError::DeletionUnproven)
        ));
        symlink(parent.join("moved.service"), &directory)?;
        assert!(matches!(
            bound.observe_empty(),
            Err(AttemptCgroupError::PathOpen(_))
        ));
        fs::remove_file(&directory)?;
        fs::create_dir(&directory)?;
        fs::write(directory.join("cgroup.events"), b"populated 0\n")?;
        assert!(matches!(
            bound.observe_empty(),
            Err(AttemptCgroupError::PathReused)
        ));
        Ok(())
    }

    #[test]
    fn symlinked_path_and_events_are_rejected() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let parent = temporary.path().join("system.slice");
        let actual = parent.join("actual.service");
        fs::create_dir_all(&actual)?;
        fs::write(actual.join("cgroup.events"), b"populated 0\n")?;
        symlink(&actual, parent.join("test.service"))?;
        let root = File::open(temporary.path())?;
        let rejected = BoundAttemptCgroup::open(
            CgroupRoot::for_test(root),
            TransientServiceUnitName::from_attempt_id([3; 16])?,
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/test")?,
            "/system.slice/test.service".to_owned(),
        );
        assert!(matches!(rejected, Err(AttemptCgroupError::PathOpen(_))));

        fs::remove_file(parent.join("test.service"))?;
        fs::create_dir(parent.join("test.service"))?;
        symlink(
            actual.join("cgroup.events"),
            parent.join("test.service/cgroup.events"),
        )?;
        let rejected = BoundAttemptCgroup::open(
            CgroupRoot::for_test(File::open(temporary.path())?),
            TransientServiceUnitName::from_attempt_id([4; 16])?,
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/test")?,
            "/system.slice/test.service".to_owned(),
        );
        assert!(matches!(rejected, Err(AttemptCgroupError::EventsOpen(_))));
        Ok(())
    }

    #[test]
    fn malformed_or_oversized_kernel_events_fail_closed() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path().join("system.slice/test.service");
        fs::create_dir_all(&directory)?;
        let events = directory.join("cgroup.events");
        fs::write(&events, b"frozen 0\n")?;
        let root = File::open(temporary.path())?;
        let unit_name = TransientServiceUnitName::from_attempt_id([5; 16])?;
        let unit_path = OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/test")?;
        let make_bound = || {
            BoundAttemptCgroup::open(
                CgroupRoot::for_test(root.try_clone().map_err(AttemptCgroupError::Metadata)?),
                unit_name.clone(),
                unit_path.clone(),
                "/system.slice/test.service".to_owned(),
            )
        };
        assert!(matches!(
            make_bound(),
            Err(AttemptCgroupError::MalformedEvents)
        ));
        fs::write(&events, b"populated 0\n")?;
        let mut bound = make_bound()?;
        fs::write(&events, b"populated 2\n")?;
        assert!(matches!(
            bound.observe_empty(),
            Err(AttemptCgroupError::MalformedEvents)
        ));
        fs::write(&events, vec![b'x'; MAX_EVENTS_BYTES + 1])?;
        assert!(matches!(
            bound.observe_empty(),
            Err(AttemptCgroupError::EventsTooLong)
        ));
        Ok(())
    }

    #[test]
    fn unreadable_initial_events_fail_closed() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path().join("system.slice/test.service");
        fs::create_dir_all(directory.join("cgroup.events"))?;
        let error = BoundAttemptCgroup::open(
            CgroupRoot::for_test(File::open(temporary.path())?),
            TransientServiceUnitName::from_attempt_id([6; 16])?,
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/test")?,
            "/system.slice/test.service".to_owned(),
        )
        .err();
        assert!(matches!(error, Some(AttemptCgroupError::EventsRead(_))));
        let error = BoundAttemptCgroup::open_with_metadata(
            CgroupRoot::for_test(File::open(temporary.path())?),
            TransientServiceUnitName::from_attempt_id([7; 16])?,
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/test")?,
            "/system.slice/test.service".to_owned(),
            |_| Err(std::io::Error::other("injected metadata failure")),
        )
        .err();
        assert!(matches!(error, Some(AttemptCgroupError::Metadata(_))));
        Ok(())
    }

    #[test]
    fn probe_reports_the_real_descriptor_outcome() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("events");
        fs::write(&path, b"populated 0\n")?;
        probe_retained_events(&File::open(&path)?)?;
        let write_only = fs::OpenOptions::new().write(true).open(&path)?;
        let error = probe_retained_events(&write_only).err();
        assert_eq!(
            error.and_then(|error| error.raw_os_error()),
            Some(Errno::BADF.raw_os_error())
        );
        let error = probe_retained_events(&File::open(temporary.path())?).err();
        assert_eq!(
            error.and_then(|error| error.raw_os_error()),
            Some(Errno::ISDIR.raw_os_error())
        );
        Ok(())
    }

    #[test]
    fn kernfs_removal_is_proven_only_by_enodev_on_the_retained_events() -> Result<(), Box<dyn Error>>
    {
        let temporary = tempfile::tempdir()?;
        let parent = temporary.path().join("system.slice");
        let directory = parent.join("test.service");
        fs::create_dir_all(&directory)?;
        fs::write(directory.join("cgroup.events"), b"populated 0\n")?;
        let mut bound = BoundAttemptCgroup::open(
            CgroupRoot::for_test(File::open(temporary.path())?),
            TransientServiceUnitName::from_attempt_id([9; 16])?,
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/test")?,
            "/system.slice/test.service".to_owned(),
        )?;
        // A renamed live cgroup keeps a link count and a readable events file.
        fs::rename(&directory, parent.join("moved.service"))?;
        assert!(matches!(
            bound.observe_empty(),
            Err(AttemptCgroupError::DeletionUnproven)
        ));
        // The same live node stays unproven even if it reports populated.
        fs::write(parent.join("moved.service/cgroup.events"), b"populated 1\n")?;
        assert!(matches!(
            bound.observe_empty(),
            Err(AttemptCgroupError::DeletionUnproven)
        ));
        // kernfs answers ENODEV for a removed node whose link count is kept.
        let removed = bound.observe_empty_with(
            File::metadata,
            |_| {
                Err(std::io::Error::from_raw_os_error(
                    Errno::NODEV.raw_os_error(),
                ))
            },
            read_retained_events,
        )?;
        assert_eq!(removed.basis(), AttemptCgroupEmptyBasis::Deleted);
        assert_eq!(removed.raw_events(), None);
        // Any other errno, or a non-OS error, fails closed.
        for errno in [Errno::IO, Errno::ACCESS, Errno::NOENT, Errno::BADF] {
            assert!(matches!(
                bound.observe_empty_with(
                    File::metadata,
                    |_| Err(std::io::Error::from_raw_os_error(errno.raw_os_error())),
                    read_retained_events,
                ),
                Err(AttemptCgroupError::DeletionUnproven)
            ));
        }
        assert!(matches!(
            bound.observe_empty_with(
                File::metadata,
                |_| Err(std::io::Error::other("no errno")),
                read_retained_events,
            ),
            Err(AttemptCgroupError::DeletionUnproven)
        ));
        Ok(())
    }

    #[test]
    fn reading_retained_events_leaves_the_shared_file_offset_untouched(
    ) -> Result<(), Box<dyn Error>> {
        use std::io::{Seek as _, SeekFrom};

        let root = tempfile::tempdir()?;
        let path = root.path().join("cgroup.events");
        let events = b"populated 0\nfrozen 0\n";
        fs::write(&path, events)?;
        let mut primary = File::open(path)?;
        let clone = primary.try_clone()?;
        primary.seek(SeekFrom::Start(3))?;

        assert_eq!(read_retained_events(&clone)?, events);
        assert_eq!(read_retained_events(&primary)?, events);
        assert_eq!(primary.stream_position()?, 3);
        Ok(())
    }

    /// A cgroup removed between the path check and the events read answers `ENODEV` to the read.
    #[test]
    fn a_cgroup_removed_during_the_events_read_is_deleted() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path().join("system.slice/test.service");
        fs::create_dir_all(&directory)?;
        fs::write(directory.join("cgroup.events"), b"populated 1\n")?;
        let bound = BoundAttemptCgroup::open(
            CgroupRoot::for_test(File::open(temporary.path())?),
            TransientServiceUnitName::from_attempt_id([10; 16])?,
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/test")?,
            "/system.slice/test.service".to_owned(),
        )?;
        let nodev = || std::io::Error::from_raw_os_error(Errno::NODEV.raw_os_error());
        let removed =
            bound.observe_empty_with(File::metadata, probe_retained_events, |_| Err(nodev()))?;
        assert_eq!(removed.basis(), AttemptCgroupEmptyBasis::Deleted);
        assert_eq!(removed.raw_events(), None);
        // Any other failure of the read is the read's own error, and a populated cgroup stays so.
        let other = bound.observe_empty_with(File::metadata, probe_retained_events, |_| {
            Err(std::io::Error::from_raw_os_error(Errno::IO.raw_os_error()))
        });
        assert!(matches!(other, Err(AttemptCgroupError::EventsRead(_))));
        let populated =
            bound.observe_empty_with(File::metadata, probe_retained_events, read_retained_events);
        assert!(matches!(populated, Err(AttemptCgroupError::StillPopulated)));
        let empty = bound.observe_empty_with(File::metadata, probe_retained_events, |_| {
            Ok(b"populated 0\n".to_vec())
        })?;
        assert_eq!(empty.basis(), AttemptCgroupEmptyBasis::Events);
        let long = bound.observe_empty_with(File::metadata, probe_retained_events, |_| {
            Ok(vec![b'x'; 4097])
        });
        assert!(matches!(long, Err(AttemptCgroupError::EventsTooLong)));
        let full = vec![b'x'; MAX_EVENTS_BYTES];
        assert_eq!(bound.read_events(|_| Ok(full.clone()))?, full);
        Ok(())
    }

    #[test]
    fn identity_metadata_failures_do_not_prove_emptiness() -> Result<(), Box<dyn Error>> {
        let temporary = tempfile::tempdir()?;
        let directory = temporary.path().join("system.slice/test.service");
        fs::create_dir_all(&directory)?;
        fs::write(directory.join("cgroup.events"), b"populated 0\n")?;
        let bound = BoundAttemptCgroup::open(
            CgroupRoot::for_test(File::open(temporary.path())?),
            TransientServiceUnitName::from_attempt_id([8; 16])?,
            OwnedObjectPath::try_from("/org/freedesktop/systemd1/unit/test")?,
            "/system.slice/test.service".to_owned(),
        )?;
        let retained_error = bound
            .observe_empty_with(
                |_| Err(std::io::Error::other("injected retained metadata failure")),
                probe_retained_events,
                read_retained_events,
            )
            .err();
        assert!(matches!(
            retained_error,
            Some(AttemptCgroupError::Metadata(_))
        ));
        let mut reads = 0;
        let reopened_error = bound
            .observe_empty_with(
                |file| {
                    reads += 1;
                    if reads == 2 {
                        Err(std::io::Error::other("injected reopened metadata failure"))
                    } else {
                        file.metadata()
                    }
                },
                probe_retained_events,
                read_retained_events,
            )
            .err();
        assert!(matches!(
            reopened_error,
            Some(AttemptCgroupError::Metadata(_))
        ));
        assert_eq!(reads, 2);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn containment_is_exact_absence_beneath_the_retained_root() -> Result<(), Box<dyn Error>> {
        let root = tempfile::tempdir()?;
        fs::create_dir_all(root.path().join("system.slice/unit.service"))?;
        fs::write(root.path().join("file"), b"")?;
        let cgroups = CgroupRoot::for_test(File::open(root.path())?);
        assert!(cgroups.contains("/system.slice/unit.service")?);
        assert!(!cgroups.contains("/system.slice/gone.service")?);
        assert!(matches!(
            cgroups.contains("system.slice"),
            Err(AttemptCgroupError::InvalidPath)
        ));
        assert!(matches!(
            cgroups.contains("/file"),
            Err(AttemptCgroupError::PathOpen(Errno::NOTDIR))
        ));
        Ok(())
    }
}
