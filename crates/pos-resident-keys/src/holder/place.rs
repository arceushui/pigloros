//! The directory the copy is written to: its mark and its file system.

use std::fs::read;
use std::io;
use std::path::{Path, PathBuf};

use rustix::fd::OwnedFd;
use rustix::fs::{self, AtFlags, FsWord, Mode, OFlags, StatxFlags, CWD};
use rustix::io::Errno;

use super::files::{self, Found};
use super::Names;

/// The whole content of the mark of a set-up second place.
pub(super) const MARK: &[u8] = b"PiglorOS.ResidentCopyPlace.v1";

/// The file system types that give their parts device numbers of their own.
const BTRFS_SUPER_MAGIC: FsWord = 0x9123_683E;
const ZFS_SUPER_MAGIC: FsWord = 0x2FC1_2FC1;

/// What the mount table says of the file system of a second place.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidentPlaceMountV1 {
    /// The device or share that is mounted.
    pub source: String,
    /// Where it is mounted, as the mount table writes it.
    pub mount_point: String,
}

/// What more than one device number may share.
#[derive(Debug, Eq, PartialEq)]
enum Pool {
    /// Nothing: the device number tells the file system apart.
    Own,
    /// The source that the mount table names.
    Btrfs(String),
    /// The first part of that source.
    Zfs(String),
}

/// What tells two directories' file systems apart.
#[derive(Debug)]
struct FileSystem {
    device: u64,
    pool: Pool,
}

impl FileSystem {
    /// Whether two directories are on one file system.
    fn same(&self, other: &Self) -> bool {
        self.device == other.device || (self.pool != Pool::Own && self.pool == other.pool)
    }
}

/// The pool of a file system of a type, from its source in the mount table.
/// `None` if the source is needed and isn't known.
fn pool(kind: FsWord, source: Option<&str>) -> Option<Pool> {
    match kind {
        BTRFS_SUPER_MAGIC => source.map(|source| Pool::Btrfs(source.to_owned())),
        ZFS_SUPER_MAGIC => source
            .and_then(|source| source.split('/').next())
            .map(|first| Pool::Zfs(first.to_owned())),
        _ => Some(Pool::Own),
    }
}

/// The mount point and the source that a mount table names for a mount id.
fn mount_line(table: &str, mount_id: u64) -> Option<(&str, &str)> {
    let wanted = mount_id.to_string();
    table
        .lines()
        .filter_map(|line| line.split_once(" - "))
        .find(|(before, _)| before.split(' ').next() == Some(wanted.as_str()))
        .and_then(|(before, after)| before.split(' ').nth(4).zip(after.split(' ').nth(1)))
}

/// A field of the mount table, with its escapes of a space, a tab, a line
/// end and a backslash undone. The backslash comes last.
fn unescaped(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// What a mount table says of a mount id, with the names as they are.
fn named_mount(table: &str, mount_id: u64) -> Option<ResidentPlaceMountV1> {
    mount_line(table, mount_id).map(|(mount_point, source)| ResidentPlaceMountV1 {
        source: unescaped(source),
        mount_point: unescaped(mount_point),
    })
}

/// A mount table as text. A name that isn't UTF-8, of any mount on the host,
/// must not hide the other mounts.
fn table_text(table: &[u8]) -> String {
    String::from_utf8_lossy(table).into_owned()
}

/// The mount id of an open directory and the mount table of the process.
fn mount_table_of(directory: &OwnedFd) -> Option<(u64, String)> {
    let mask = StatxFlags::MNT_ID;
    let status = fs::statx(directory, "", AtFlags::EMPTY_PATH, mask)
        .ok()
        .filter(|status| StatxFlags::from_bits_retain(status.stx_mask).contains(mask));
    let table = read("/proc/self/mountinfo")
        .ok()
        .map(|table| table_text(&table));
    status.map(|status| status.stx_mnt_id).zip(table)
}

/// What the mount table says of the file system of a directory.
fn mount_of(directory: &OwnedFd) -> Option<ResidentPlaceMountV1> {
    mount_table_of(directory).and_then(|(mount_id, table)| named_mount(&table, mount_id))
}

/// The source that the mount table names for the file system of a directory.
fn source_of(directory: &OwnedFd) -> Option<String> {
    mount_of(directory).map(|mount| mount.source)
}

/// The file system of an open directory, read as one of a given type.
fn file_system(directory: &OwnedFd, kind: FsWord) -> Option<FileSystem> {
    let source = match kind {
        BTRFS_SUPER_MAGIC | ZFS_SUPER_MAGIC => source_of(directory),
        _ => None,
    };
    let pool = pool(kind, source.as_deref());
    let device = fs::fstat(directory).ok().map(|stat| stat.st_dev);
    device
        .zip(pool)
        .map(|(device, pool)| FileSystem { device, pool })
}

fn typed(directory: &OwnedFd) -> Option<FileSystem> {
    fs::fstatfs(directory)
        .ok()
        .and_then(|system| file_system(directory, system.f_type))
}

/// The file system of a directory that the second place may not share.
fn file_system_at(path: &Path) -> Option<FileSystem> {
    let flags = OFlags::PATH.union(OFlags::CLOEXEC);
    fs::openat(CWD, path, flags, Mode::empty())
        .ok()
        .and_then(|directory| typed(&directory))
}

/// Whether so many blocks of a size hold the wanted bytes.
const fn has_space(blocks: u64, block_size: u64, needed: u64) -> bool {
    blocks.saturating_mul(block_size) >= needed
}

/// The second place of a holder, and what it may not share a file system with.
#[derive(Clone)]
pub(super) struct Place {
    pub(super) path: PathBuf,
    /// The root, the state directory and the directories the caller names.
    pub(super) elsewhere: Vec<PathBuf>,
    pub(super) names: &'static Names,
}

impl Place {
    pub(super) fn open(&self) -> io::Result<OwnedFd> {
        files::open_directory(&self.path)
    }

    /// Whether the open directory is private and on a file system of its own.
    pub(super) fn usable(&self, directory: &OwnedFd) -> bool {
        let private = fs::fstat(directory).is_ok_and(|stat| files::private_directory(&stat));
        private && self.apart(directory)
    }

    /// Whether the open directory can be set up: it is usable, and what
    /// stands under the names of the mark and the copy are private files.
    pub(super) fn can_be_set_up(&self, directory: &OwnedFd) -> bool {
        self.usable(directory)
            && private_or_absent(directory, self.names.mark)
            && private_or_absent(directory, self.names.copy)
    }

    /// What the mount table says of the place, if it can be set up. Nothing
    /// is written.
    pub(super) fn mount(&self) -> Option<ResidentPlaceMountV1> {
        self.open()
            .ok()
            .filter(|directory| self.can_be_set_up(directory))
            .and_then(|directory| mount_of(&directory))
    }

    /// Whether the open directory shares no file system with another one. A
    /// directory whose file system isn't known counts as shared.
    fn apart(&self, directory: &OwnedFd) -> bool {
        typed(directory).is_some_and(|place| {
            self.elsewhere
                .iter()
                .all(|other| file_system_at(other).is_some_and(|other| !place.same(&other)))
        })
    }

    /// Whether the exact mark of a set-up place is there.
    pub(super) fn marked(&self, directory: &OwnedFd) -> bool {
        matches!(
            files::read(directory, self.names.mark, MARK.len()),
            Found::File { bytes, private: true } if bytes == MARK
        )
    }

    /// Whether the unfinished file of a copy can be made and removed, and
    /// there is space for a copy of `needed` bytes.
    pub(super) fn can_be_written(&self, directory: &OwnedFd, needed: u64) -> bool {
        let unfinished = files::unfinished(self.names.copy);
        files::Unfinished::create(directory, self.names.copy, &mut files::no_hook())
            .is_ok_and(|_| files::remove(directory, &unfinished).is_ok())
            && fs::fstatvfs(directory)
                .is_ok_and(|system| has_space(system.f_bavail, system.f_frsize, needed))
    }
}

/// Whether nothing, or a private file, stands under a name.
fn private_or_absent(directory: &OwnedFd, name: &str) -> bool {
    fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).map_or_else(
        |error| error == Errno::NOENT,
        |stat| files::private_file(&stat),
    )
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
