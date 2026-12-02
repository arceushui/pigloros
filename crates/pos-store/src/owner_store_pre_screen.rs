#![cfg(any(test, feature = "test-support"))]
//! ADR-137 L4 step 1: the pre-screen of an installed store's main candidate.
//!
//! With no admission or interlock held, the pre-screen opens the database
//! directory and the main basename with the noncrossing `openat2` rules, keeps
//! an `O_PATH | O_NOFOLLOW | O_CLOEXEC` main witness and requires a regular,
//! euid-owned, exactly `0600`, singly linked file in a private `0700`
//! directory. Its `(dev, ino)` is the one coordination key of the root guard
//! in [`crate::owner_store_composition`]: the mode lock, the consent lease and
//! the qualified constructor take it from there by reference and never derive
//! a key from the path again (ADR-137 Amendment 1, ADR-123 Amendment 1).
//!
//! The key is coordination state, not key, consent or store authority. This
//! module creates nothing and stays test-support gated until #1438.

use std::path::Path;

use pos_crypto::subject_nonce_ledger::SubjectStoreFileIdV1;

use crate::owner_store_interlock::CheckedNamespace;

/// The pre-screened main-file candidate of one store (ADR-137 L4 step 1).
///
/// It retains the directory descriptor and the main witness it screened, so
/// the locks keyed on it open the coordination child of that same directory.
#[must_use = "the pre-screen keys the mode lock, the lease and the qualified open"]
pub struct OwnerStorePreScreenV1 {
    namespace: CheckedNamespace,
}

impl OwnerStorePreScreenV1 {
    /// Pre-screen `main_basename` in an explicit private test database
    /// directory, or `None` for bad metadata or a failed lookup.
    pub(crate) fn screen(test_database_directory: &Path, main_basename: &str) -> Option<Self> {
        CheckedNamespace::open(test_database_directory, main_basename)
            .ok()
            .map(|namespace| Self { namespace })
    }

    /// The coordination key: the screened main candidate's device and inode.
    #[must_use]
    pub const fn key(&self) -> SubjectStoreFileIdV1 {
        SubjectStoreFileIdV1::Linux {
            device: self.namespace.main.stat.st_dev,
            inode: self.namespace.main.stat.st_ino,
        }
    }

    /// The retained directory and main witness of the pre-screen.
    pub(crate) const fn namespace(&self) -> &CheckedNamespace {
        &self.namespace
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn private_directory() -> std::io::Result<tempfile::TempDir> {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
    }

    fn create(directory: &Path, name: &str, mode: u32) -> TestResult {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(directory.join(name))?;
        std::fs::set_permissions(directory.join(name), std::fs::Permissions::from_mode(mode))?;
        Ok(())
    }

    #[test]
    fn the_key_is_the_screened_main_device_and_inode() -> TestResult {
        let directory = private_directory()?;
        create(directory.path(), "main", 0o600)?;
        let pre_screen =
            OwnerStorePreScreenV1::screen(directory.path(), "main").ok_or("pre-screen refused")?;
        let metadata = std::fs::metadata(directory.path().join("main"))?;
        assert_eq!(
            pre_screen.key(),
            SubjectStoreFileIdV1::Linux {
                device: metadata.dev(),
                inode: metadata.ino(),
            }
        );
        assert_eq!(
            [
                pre_screen.namespace().main.stat.st_dev,
                pre_screen.namespace().main.stat.st_ino
            ],
            [metadata.dev(), metadata.ino()]
        );
        Ok(())
    }

    #[test]
    fn the_key_stays_the_screened_one_after_a_rename() -> TestResult {
        let directory = private_directory()?;
        create(directory.path(), "main", 0o600)?;
        let pre_screen =
            OwnerStorePreScreenV1::screen(directory.path(), "main").ok_or("pre-screen refused")?;
        let screened = pre_screen.key();
        std::fs::rename(directory.path().join("main"), directory.path().join("kept"))?;
        create(directory.path(), "main", 0o600)?;
        assert_eq!(pre_screen.key(), screened);
        let replacement =
            OwnerStorePreScreenV1::screen(directory.path(), "main").ok_or("pre-screen refused")?;
        assert_ne!(replacement.key(), screened);
        Ok(())
    }

    #[test]
    fn unsafe_or_missing_candidates_are_refused_and_nothing_is_created() -> TestResult {
        let directory = private_directory()?;
        assert!(OwnerStorePreScreenV1::screen(directory.path(), "main").is_none());
        create(directory.path(), "shared", 0o644)?;
        assert!(OwnerStorePreScreenV1::screen(directory.path(), "shared").is_none());
        create(directory.path(), "linked", 0o600)?;
        std::fs::hard_link(
            directory.path().join("linked"),
            directory.path().join("alias"),
        )?;
        assert!(OwnerStorePreScreenV1::screen(directory.path(), "linked").is_none());
        std::os::unix::fs::symlink(
            directory.path().join("shared"),
            directory.path().join("link"),
        )?;
        assert!(OwnerStorePreScreenV1::screen(directory.path(), "link").is_none());
        assert!(OwnerStorePreScreenV1::screen(Path::new("relative"), "main").is_none());
        let names = std::fs::read_dir(directory.path())?.count();
        assert_eq!(names, 4);
        Ok(())
    }
}
