#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! Quiescent installation of the coordination child.
//!
//! This is the one step that creates the coordination child and its
//! reserved entries; participants such as
//! [`crate::owner_store_interlock::OwnerStoreFileInterlockV1`] only open them.
//! This module is available only in tests and `test-support` builds. It grants
//! no store, key or consent authority and never opens `SQLite`.

use std::io::Read;
use std::path::Path;

use pos_core::CoreError;
use rustix::fd::OwnedFd;
use rustix::fs::{self, AtFlags, Mode, OFlags};
use rustix::io::{self, Errno};

use crate::owner_store_interlock::{
    enforce, open_coordination_directory, optional_file, reserved_names, same_file,
    verify_lock_entry, CheckedNamespace, RESOLVE,
};

const NAMESPACE: &str = crate::protected_sqlite_namespace::COORDINATION_DIRECTORY;

/// The first 16 bytes of every `SQLite` 3 database file.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// What one quiescent installation run did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerStoreInstallationV1 {
    /// The run created the coordination child or at least one reserved entry;
    /// a rerun after an interrupted installation reports this too.
    Installed,
    /// The child and every reserved entry already existed and passed the
    /// checks; nothing was created.
    AlreadyInstalled,
}

/// Install the coordination child of the main file `main_basename` in an
/// explicit private test database directory.
///
/// The caller is the operator's offline installation step. It asserts that no
/// participant or ordinary process has the store open, and it must hold the
/// sibling Gateway mode lock exclusively for the whole call,
/// refusing on contention. This function does not take or check that lock:
/// it lives in the Gateway, whose installation command takes it.
///
/// The directory must be absolute, euid-owned, exactly 0700 and not on NFS.
/// The main file must be a singly linked regular/euid/0600 `SQLite` 3 database
/// in WAL mode, as the existing ordinary creation route leaves it; no
/// `-journal` entry may exist and existing WAL/SHM entries must pass the same
/// file policy. The run never opens `SQLite`, so it does not check that the
/// schema exists; that is left to the store's later `SQLite` open. The run
/// then:
///
/// 1. creates the child with mode 0700, or reuses an existing one, and checks
///    it is a private/euid/0700 directory, physically distinct from its
///    parent;
/// 2. syncs the database directory;
/// 3. creates each §3b reserved entry exclusively with mode 0600, or checks an
///    existing one; an entry that appears between the check and the creation
///    refuses, and nothing is replaced;
/// 4. syncs the child.
///
/// # Errors
/// Returns a fixed storage refusal for any failed precondition or step. No
/// path or OS diagnostic escapes. A refusal leaves every existing entry as it
/// was, so the operator can rerun the installation. The process umask must
/// keep the owner bits: a child or entry created without them fails its
/// check and stays on disk, and a rerun refuses it until the operator
/// removes it.
pub fn install_owner_store_namespace_v1(
    test_database_directory: &Path,
    main_basename: &str,
) -> Result<OwnerStoreInstallationV1, CoreError> {
    checked_namespace(test_database_directory, main_basename)
        .and_then(|namespace| {
            install_child(&namespace).and_then(|created| namespace.recheck().map(|()| created))
        })
        .map(|created| {
            if created {
                OwnerStoreInstallationV1::Installed
            } else {
                OwnerStoreInstallationV1::AlreadyInstalled
            }
        })
        .map_err(|_| refusal())
}

/// Check the preconditions of [`install_owner_store_namespace_v1`] that need
/// no write, and report whether the coordination child is still absent.
///
/// The caller holds the same exclusive sibling lock and asserts the same
/// quiescence as for the installation. `Ok(true)` means the preconditions
/// hold and no child exists, so a following installation creates it;
/// `Ok(false)` means they hold and a child entry already exists. An
/// uncertain lookup of the child refuses instead of reporting either.
///
/// # Errors
/// Returns the same fixed storage refusal as the installation for a failed
/// precondition or an uncertain lookup. Nothing is created.
pub fn owner_store_namespace_absent_v1(
    test_database_directory: &Path,
    main_basename: &str,
) -> Result<bool, CoreError> {
    checked_namespace(test_database_directory, main_basename)
        .and_then(|namespace| child_absent(&namespace))
        .map_err(|_| refusal())
}

fn refusal() -> CoreError {
    CoreError::Storage("protected store installation unavailable".to_owned())
}

/// Open the directory and main file and require a WAL `SQLite` header.
fn checked_namespace(directory: &Path, main_basename: &str) -> io::Result<CheckedNamespace> {
    CheckedNamespace::open(directory, main_basename)
        .and_then(|namespace| check_wal_database(&namespace, main_basename).map(|()| namespace))
}

/// Whether the child entry is definitely missing; any other lookup failure is
/// an error.
fn child_absent(namespace: &CheckedNamespace) -> io::Result<bool> {
    match fs::statat(&namespace.directory, NAMESPACE, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(false),
        Err(Errno::NOENT) => Ok(true),
        Err(error) => Err(error),
    }
}

/// Require a `SQLite` 3 header whose write and read versions select WAL.
fn check_wal_database(namespace: &CheckedNamespace, main_basename: &str) -> io::Result<()> {
    fs::openat2(
        &namespace.directory,
        main_basename,
        OFlags::RDONLY
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC),
        Mode::empty(),
        RESOLVE,
    )
    .and_then(|descriptor| {
        fs::fstat(&descriptor)
            .and_then(|stat| enforce(same_file(&stat, &namespace.main.stat)))
            .and_then(|()| {
                let mut header = [0; 20];
                std::fs::File::from(descriptor)
                    .read_exact(&mut header)
                    .map_err(|_| Errno::IO)
                    .map(|()| header)
            })
    })
    .and_then(|header| enforce(wal_header(&header)))
}

/// Whether the first 20 bytes of a database file are a `SQLite` 3 header in
/// WAL mode: file format write and read versions both 2.
fn wal_header(header: &[u8; 20]) -> bool {
    header[..16] == *SQLITE_MAGIC && header[18] == 2 && header[19] == 2
}

/// Create or reuse the child and every reserved entry, syncing the directory
/// after the child and the child after its entries. Returns whether an entry
/// was created; a newly created child always gets new entries.
fn install_child(namespace: &CheckedNamespace) -> io::Result<bool> {
    // Every mkdirat error is deliberately ignored: the open is the authority.
    // A failure leaves either no child, which the open refuses, or an existing
    // entry, which the open checks and then reuses or refuses.
    fs::mkdirat(&namespace.directory, NAMESPACE, Mode::RWXU)
        .or(Ok(()))
        .and_then(|()| open_coordination_directory(&namespace.directory))
        .and_then(|child| {
            readable_directory(&namespace.directory)
                .and_then(fs::fsync)
                .and_then(|()| {
                    reserved_names(&namespace.main.stat)
                        .iter()
                        .try_fold(false, |created, name| {
                            ensure_entry(&child, name).map(|entry| created || entry)
                        })
                })
                .and_then(|created| {
                    readable_directory(&child)
                        .and_then(fs::fsync)
                        .map(|()| created)
                })
        })
}

/// A readable descriptor of the directory behind the `O_PATH` `directory`,
/// which `fsync` requires.
fn readable_directory(directory: &OwnedFd) -> io::Result<OwnedFd> {
    fs::openat2(
        directory,
        ".",
        OFlags::RDONLY
            .union(OFlags::DIRECTORY)
            .union(OFlags::CLOEXEC),
        Mode::empty(),
        RESOLVE,
    )
    .and_then(|readable| {
        fs::fstat(directory)
            .and_then(|expected| fs::fstat(&readable).map(|stat| same_file(&expected, &stat)))
            .and_then(enforce)
            .map(|()| readable)
    })
}

/// Check an existing reserved entry, or create a missing one exclusively.
/// Returns whether it was created.
fn ensure_entry(child: &OwnedFd, name: &str) -> io::Result<bool> {
    optional_file(child, name).and_then(|observed| match observed {
        Some(_) => Ok(false),
        None => create_entry(child, name).map(|()| true),
    })
}

/// Create the reserved entry `name` with `O_EXCL` and mode 0600 and check it.
/// An entry that already exists refuses and is left as it is.
fn create_entry(child: &OwnedFd, name: &str) -> io::Result<()> {
    fs::openat2(
        child,
        name,
        OFlags::RDWR
            .union(OFlags::CREATE)
            .union(OFlags::EXCL)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC),
        Mode::RUSR.union(Mode::WUSR),
        RESOLVE,
    )
    .and_then(|descriptor| verify_lock_entry(child, name, &descriptor))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn header(magic: &[u8; 16], write: u8, read: u8) -> [u8; 20] {
        let mut header = [0; 20];
        header[..16].copy_from_slice(magic);
        header[16] = 0x10;
        header[18] = write;
        header[19] = read;
        header
    }

    #[test]
    fn only_a_sqlite_3_header_in_wal_mode_is_accepted() {
        assert!(wal_header(&header(SQLITE_MAGIC, 2, 2)));
        assert!(!wal_header(&header(SQLITE_MAGIC, 1, 1)));
        assert!(!wal_header(&header(SQLITE_MAGIC, 2, 1)));
        assert!(!wal_header(&header(SQLITE_MAGIC, 1, 2)));
        assert!(!wal_header(&header(b"SQLite format 2\0", 2, 2)));
    }

    fn private_store() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let main = directory.path().join("main.db");
        drop(crate::sqlite::SqliteStore::open(&main.to_string_lossy())?);
        for name in ["main.db", "main.db-wal", "main.db-shm"] {
            let file = directory.path().join(name);
            if file.exists() {
                std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600))?;
            }
        }
        Ok(directory)
    }

    #[test]
    fn the_child_is_reported_absent_until_it_is_installed() -> TestResult {
        let directory = private_store()?;
        assert!(owner_store_namespace_absent_v1(
            directory.path(),
            "main.db"
        )?);
        assert_eq!(
            install_owner_store_namespace_v1(directory.path(), "main.db")?,
            OwnerStoreInstallationV1::Installed
        );
        assert!(!owner_store_namespace_absent_v1(
            directory.path(),
            "main.db"
        )?);
        assert!(owner_store_namespace_absent_v1(directory.path(), "missing.db").is_err());
        assert!(!directory.path().join("missing.db").exists());
        Ok(())
    }

    #[test]
    fn an_uncertain_child_lookup_refuses_instead_of_reporting_absence() -> TestResult {
        let directory = private_store()?;
        let namespace = checked_namespace(directory.path(), "main.db")?;
        assert_eq!(child_absent(&namespace), Ok(true));
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o000))?;
        let uncertain = child_absent(&namespace);
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        assert_eq!(uncertain, Err(Errno::ACCESS));
        Ok(())
    }

    #[test]
    fn creating_an_existing_entry_refuses_without_replacing_it() -> TestResult {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        std::fs::write(directory.path().join("entry"), b"kept")?;
        let child = fs::openat(
            fs::CWD,
            directory.path(),
            OFlags::PATH.union(OFlags::DIRECTORY),
            Mode::empty(),
        )?;
        assert_eq!(create_entry(&child, "entry"), Err(Errno::EXIST));
        assert_eq!(std::fs::read(directory.path().join("entry"))?, b"kept");
        Ok(())
    }
}
