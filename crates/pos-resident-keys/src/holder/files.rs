//! Private files: their checks, the lock and the write that replaces a file
//! whole.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::Path;
use std::time::SystemTime;

use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags, Stat, CWD};
use rustix::io::Errno;

use crate::ResidentKeyErrorV1;

const OWNER_ONLY: Mode = Mode::RUSR.union(Mode::WUSR);
const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
// Without `NONBLOCK`, opening a pipe would wait for a writer.
const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const LOCK_FLAGS: OFlags = OFlags::RDWR
    .union(OFlags::CREATE)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const NEW_FLAGS: OFlags = OFlags::WRONLY
    .union(OFlags::CREATE)
    .union(OFlags::EXCL)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// A point of a write after which a test can stop it or interfere.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Step {
    Created,
    Written,
    Synced,
    /// The unfinished name still meant the open file.
    Rechecked,
    Renamed,
    DirectorySynced,
}

/// Runs after each step of a write. An error stops the write there.
pub(super) type Hook = Box<dyn FnMut(Step) -> io::Result<()> + Send>;

pub(super) fn no_hook() -> Hook {
    Box::new(|_| Ok(()))
}

pub(super) fn enforce(accepted: bool) -> io::Result<()> {
    accepted.then_some(()).ok_or_else(|| Errno::ACCESS.into())
}

fn private(stat: &Stat, kind: FileType, mode: u32) -> bool {
    FileType::from_raw_mode(stat.st_mode) == kind
        && stat.st_uid == rustix::process::geteuid().as_raw()
        && stat.st_mode & 0o7777 == mode
}

/// A regular file of the service user with mode `0600` and one link.
pub(super) fn private_file(stat: &Stat) -> bool {
    private(stat, FileType::RegularFile, 0o600) && stat.st_nlink == 1
}

/// A directory of the service user with mode `0700`.
pub(super) fn private_directory(stat: &Stat) -> bool {
    private(stat, FileType::Directory, 0o700)
}

/// Opens a directory without following a link in its last component.
pub(super) fn open_directory(path: &Path) -> io::Result<OwnedFd> {
    enforce(path.is_absolute()).and_then(|()| {
        fs::openat(CWD, path, DIRECTORY_FLAGS, Mode::empty()).map_err(io::Error::from)
    })
}

/// The holder's state directory: private and not on NFS.
pub(super) fn open_state_directory(path: &Path) -> io::Result<OwnedFd> {
    open_directory(path).and_then(|directory| {
        fs::fstat(&directory)
            .and_then(|stat| fs::fstatfs(&directory).map(|system| (stat, system)))
            .map_err(io::Error::from)
            .and_then(|(stat, system)| {
                enforce(private_directory(&stat) && system.f_type != fs::NFS_SUPER_MAGIC)
            })
            .map(|()| directory)
    })
}

/// Whether nothing at all stands under a name.
pub(super) fn absent(directory: &OwnedFd, name: &str) -> bool {
    matches!(
        fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW),
        Err(Errno::NOENT)
    )
}

/// What stands under a name.
pub(super) enum Found {
    Nothing,
    /// A regular file of at most the asked size, and whether it passes the
    /// checks of a private file.
    File {
        bytes: Vec<u8>,
        private: bool,
    },
    /// Something that is no regular file, is above the size bound or may not
    /// be opened.
    Other,
    /// The disk failed.
    Unreadable,
}

/// Reads a file of at most `max` bytes.
pub(super) fn read(directory: &OwnedFd, name: &str, max: usize) -> Found {
    match fs::openat(directory, name, READ_FLAGS, Mode::empty()) {
        Ok(file) => read_open(file, max as u64).unwrap_or(Found::Unreadable),
        Err(error) => unopened(error),
    }
}

fn unopened(error: Errno) -> Found {
    if error == Errno::NOENT {
        Found::Nothing
    } else if [Errno::LOOP, Errno::NXIO, Errno::ACCESS, Errno::PERM].contains(&error) {
        Found::Other
    } else {
        Found::Unreadable
    }
}

fn read_open(file: OwnedFd, max: u64) -> io::Result<Found> {
    fs::fstat(&file).map_err(io::Error::from).and_then(|stat| {
        let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || size > max {
            return Ok(Found::Other);
        }
        let mut bytes = Vec::new();
        File::from(file)
            .take(max)
            .read_to_end(&mut bytes)
            .map(|_| Found::File {
                bytes,
                private: private_file(&stat),
            })
    })
}

/// The name under which a new content of `target` is written.
pub(super) fn unfinished(target: &str) -> String {
    format!("{target}.new")
}

/// Removes a file, if it is there.
pub(super) fn remove(directory: &OwnedFd, name: &str) -> io::Result<()> {
    fs::unlinkat(directory, name, AtFlags::empty()).or_else(|error| {
        if error == Errno::NOENT {
            Ok(())
        } else {
            Err(error.into())
        }
    })
}

/// When the file under a name was last written, if that can be read.
pub(super) fn written_at(directory: &OwnedFd, name: &str) -> Option<SystemTime> {
    fs::openat(directory, name, READ_FLAGS, Mode::empty())
        .map_err(io::Error::from)
        .and_then(|file| File::from(file).metadata())
        .and_then(|metadata| metadata.modified())
        .ok()
}

/// A new file beside the one that it will replace.
pub(super) struct Unfinished<'a> {
    directory: &'a OwnedFd,
    name: String,
    file: File,
}

impl<'a> Unfinished<'a> {
    /// Removes what was left and makes a file that must not exist yet.
    pub(super) fn create(
        directory: &'a OwnedFd,
        target: &str,
        hook: &mut Hook,
    ) -> io::Result<Self> {
        let name = unfinished(target);
        remove(directory, &name)
            .and_then(|()| {
                fs::openat(directory, &name, NEW_FLAGS, OWNER_ONLY).map_err(io::Error::from)
            })
            .and_then(|file| {
                hook(Step::Created).map(|()| Self {
                    directory,
                    name,
                    file: File::from(file),
                })
            })
    }

    /// Writes and syncs the content.
    pub(super) fn fill(&mut self, bytes: &[u8], hook: &mut Hook) -> io::Result<()> {
        self.file
            .write_all(bytes)
            .and_then(|()| hook(Step::Written))
            .and_then(|()| fs::fsync(&self.file).map_err(io::Error::from))
            .and_then(|()| hook(Step::Synced))
    }

    /// Gives the file the time at which its content was first written.
    pub(super) fn date(&self, time: SystemTime) -> io::Result<()> {
        self.file
            .set_modified(time)
            .and_then(|()| self.file.sync_all())
    }

    /// Fails if the unfinished name no longer means the open file.
    pub(super) fn check_name(&self) -> io::Result<()> {
        still_named(self.directory, &self.name, &self.file)
    }

    /// Renames the file over `target` and syncs the directory. After a
    /// failure here the content of `target` is unknown.
    pub(super) fn rename(&self, target: &str, hook: &mut Hook) -> io::Result<()> {
        rename_over(self.directory, &self.name, target, hook)
    }
}

/// Renames the unfinished form of `target` over it and syncs the directory.
pub(super) fn keep(directory: &OwnedFd, target: &str, hook: &mut Hook) -> io::Result<()> {
    rename_over(directory, &unfinished(target), target, hook)
}

fn rename_over(directory: &OwnedFd, name: &str, target: &str, hook: &mut Hook) -> io::Result<()> {
    fs::renameat(directory, name, directory, target)
        .map_err(io::Error::from)
        .and_then(|()| hook(Step::Renamed))
        .and_then(|()| fs::fsync(directory).map_err(io::Error::from))
        .and_then(|()| hook(Step::DirectorySynced))
}

const fn same_file(open: &Stat, named: &Stat) -> bool {
    open.st_dev == named.st_dev && open.st_ino == named.st_ino
}

fn still_named(directory: &OwnedFd, name: &str, file: impl AsFd) -> io::Result<()> {
    fs::fstat(file)
        .and_then(|open| {
            fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).map(|named| (open, named))
        })
        .map_err(io::Error::from)
        .and_then(|(open, named)| enforce(same_file(&open, &named)))
}

/// Takes the exclusive lock on a lock file without waiting. It is held as
/// long as the returned descriptor exists.
///
/// # Errors
/// Returns [`ResidentKeyErrorV1::Busy`] if another process holds it, and
/// [`ResidentKeyErrorV1::Unreadable`] for a lock file that can't be used.
pub(super) fn lock(directory: &OwnedFd, name: &str) -> Result<OwnedFd, ResidentKeyErrorV1> {
    let file = fs::openat(directory, name, LOCK_FLAGS, OWNER_ONLY)
        .ok()
        .filter(|file| fs::fstat(file).is_ok_and(|stat| private_file(&stat)))
        .ok_or(ResidentKeyErrorV1::Unreadable)?;
    fs::flock(&file, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| ResidentKeyErrorV1::Busy)?;
    still_named(directory, name, &file).map_or(Err(ResidentKeyErrorV1::Unreadable), |()| Ok(file))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
