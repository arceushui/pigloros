#![cfg(feature = "test-support")]
#![cfg(target_os = "linux")]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
//! A qualified owner-store handle follows, or refuses, a mode binding that a
//! second process changed.
//!
//! The second process is the test binary itself, re-executed with the change in
//! its environment and an exact filter for `second_writer_process`. A child
//! process holds every open `flock` of its parent until it starts its program,
//! so these tests have their own binary and each fixture holds one mutex.

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;
    use std::sync::{Arc, Mutex, PoisonError};

    use pos_core::error::CoreError;
    use pos_core::{
        GatewayModeBindingErrorV1, GatewayModeBindingHostV1, GatewayModeBindingPortV1,
        GatewayModeProfileRefV1,
    };
    use pos_store::owner_store_binding::{
        OwnerModeCheckV1, OwnerStoreBindingErrorV1, OwnerStoreContextV1, QualifiedSqliteStoreV1,
    };
    use pos_store::owner_store_composition::{release_retired_roots_in, OwnerStoreRootGuardV1};
    use pos_store::owner_store_installation::install_owner_store_namespace_v1;
    use pos_store::owner_store_mode_lock::OwnerStoreModeLockKindV1;
    use pos_store::sqlite::SqliteStore;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const MAIN: &str = "store.db";
    const WRITER_PATH: &str = "PIGLOROS_TEST_MODE_WRITER_PATH";
    const WRITER_CHANGE: &str = "PIGLOROS_TEST_MODE_WRITER_CHANGE";
    const REFUSED: OwnerStoreBindingErrorV1 =
        OwnerStoreBindingErrorV1::ModeBinding(GatewayModeBindingErrorV1::Mismatch);

    static ALONE: Mutex<()> = Mutex::new(());

    /// An installed store bound to the test profile.
    struct Fixture {
        directory: tempfile::TempDir,
        /// Dropped last, after the directory.
        _alone: Box<dyn std::any::Any>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            release_retired_roots_in(self.directory.path());
        }
    }

    impl Fixture {
        fn installed() -> TestResult<Self> {
            let alone: Box<dyn std::any::Any> =
                Box::new(ALONE.lock().unwrap_or_else(PoisonError::into_inner));
            let directory = tempfile::Builder::new()
                .permissions(Permissions::from_mode(0o700))
                .tempdir()?;
            let fixture = Self {
                directory,
                _alone: alone,
            };
            fixture.create_store()?;
            std::fs::set_permissions(fixture.path(), Permissions::from_mode(0o600))?;
            install_owner_store_namespace_v1(fixture.directory.path(), MAIN)?;
            Ok(fixture)
        }

        fn path(&self) -> std::path::PathBuf {
            self.directory.path().join(MAIN)
        }

        fn create_store(&self) -> TestResult {
            let path = self.path();
            let mut store = SqliteStore::open(path.to_str().ok_or("path")?)?;
            store.bind_empty_store_mode(
                GatewayModeBindingHostV1::new().authorize_bind(profile()?),
            )?;
            Ok(())
        }

        fn open(&self) -> TestResult<QualifiedSqliteStoreV1> {
            let guard = OwnerStoreRootGuardV1::lock_lease_free(
                self.directory.path(),
                MAIN,
                OwnerStoreModeLockKindV1::Shared,
            )?;
            let composed = guard
                .open(Arc::new(OwnerStoreContextV1::default()))
                .map_err(|refusal| refusal.error)?;
            Ok(composed.store)
        }
    }

    fn profile() -> TestResult<GatewayModeProfileRefV1> {
        Ok(GatewayModeProfileRefV1::try_new(
            "owner-store-binding-test",
            [7; 32],
        )?)
    }

    /// Run `change` on the installed file in another process: the native
    /// proof refuses a second connection in this one.
    fn second_writer(fixture: &Fixture, change: &str) -> TestResult {
        let status = Command::new(std::env::current_exe()?)
            .args(["--exact", "tests::second_writer_process"])
            .env(WRITER_PATH, fixture.path())
            .env(WRITER_CHANGE, change)
            .status()?;
        assert!(status.success());
        Ok(())
    }

    /// The child of [`second_writer`]; does nothing in an ordinary run.
    #[test]
    fn second_writer_process() -> TestResult {
        std::env::var_os(WRITER_PATH)
            .zip(std::env::var(WRITER_CHANGE).ok())
            .map_or(Ok(()), |(path, change)| {
                write_as_second_process(Path::new(&path), &change)
            })
    }

    fn write_as_second_process(path: &Path, change: &str) -> TestResult {
        let mut writer = SqliteStore::open_second_writer_for_test(path)?;
        let rotated = GatewayModeProfileRefV1::try_new("owner-store-binding-test", [8; 32])?;
        let other = GatewayModeProfileRefV1::try_new("owner-store-binding-other", [9; 32])?;
        let host = GatewayModeBindingHostV1::new();
        match change {
            "rotate" => {
                writer.rotate_mode(host.authorize_rotation(profile()?, rotated)?)?;
            }
            "migrate" => {
                writer.migrate_mode(host.authorize_migration(profile()?, other)?)?;
            }
            "migrate-back" => {
                writer.migrate_mode(host.authorize_migration(other, profile()?)?)?;
            }
            sql => rusqlite::Connection::open(path)?.execute_batch(sql)?,
        }
        Ok(())
    }

    #[test]
    fn a_rotation_is_followed_after_a_stale_refusal() -> TestResult {
        let fixture = Fixture::installed()?;
        let mut store = fixture.open()?;
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Current);
        second_writer(&fixture, "rotate")?;
        assert!(matches!(
            store.commit_mode_check(),
            Ok(Err(CoreError::ModeBindingStale))
        ));
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Reattached);
        assert!(!store.mode_refused());
        assert!(matches!(store.commit_mode_check(), Ok(Ok(()))));
        assert!(matches!(store.span_check(), Ok(())));
        store.close()?;
        Ok(())
    }

    /// Run `changes` in another process and require the handle to stay
    /// refused.
    fn assert_mode_refused(changes: &[&str]) -> TestResult {
        let fixture = Fixture::installed()?;
        let mut store = fixture.open()?;
        changes
            .iter()
            .try_for_each(|change| second_writer(&fixture, change))?;
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Refused);
        assert!(store.mode_refused());
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Refused);
        assert!(matches!(store.commit_mode_check(), Err(REFUSED)));
        assert!(matches!(store.span_check(), Err(REFUSED)));
        store.close()?;
        Ok(())
    }

    #[test]
    fn a_profile_change_refuses_the_handle() -> TestResult {
        assert_mode_refused(&["migrate"])
    }

    #[test]
    fn a_return_to_the_attached_profile_still_refuses() -> TestResult {
        assert_mode_refused(&["migrate", "migrate-back"])
    }

    #[test]
    fn a_removed_binding_refuses_the_handle() -> TestResult {
        assert_mode_refused(&["DELETE FROM gateway_mode_binding"])
    }

    #[test]
    fn an_epoch_behind_the_attached_one_refuses_the_handle() -> TestResult {
        let fixture = Fixture::installed()?;
        let mut store = fixture.open()?;
        second_writer(&fixture, "rotate")?;
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Reattached);
        second_writer(
            &fixture,
            "UPDATE gateway_mode_binding SET binding_epoch = 1",
        )?;
        assert_eq!(store.follow_mode_binding(), OwnerModeCheckV1::Refused);
        assert!(store.mode_refused());
        store.close()?;
        Ok(())
    }

    #[test]
    fn a_history_rewritten_to_another_profile_refuses_the_handle() -> TestResult {
        assert_mode_refused(&["UPDATE gateway_mode_binding SET profile_id = 'rewritten';
             UPDATE gateway_mode_binding_history SET profile_id = 'rewritten'"])
    }

    #[test]
    fn an_unreadable_history_refuses_the_handle() -> TestResult {
        assert_mode_refused(&["DROP TABLE gateway_mode_binding_history"])
    }
}
