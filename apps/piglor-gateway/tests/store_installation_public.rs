#![cfg(target_os = "linux")]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
//! Public ADR-123 §3a vectors for the Gateway store installation command
//! (Redmine #1467): it runs only under the exclusive sibling mode lock.

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    use piglor_gateway::gateway_signer::gateway_revocation_signer_identity_v1;
    use piglor_gateway::mode_profile::{GatewayModeErrorV1, GatewayModeStoreLockV1};
    use piglor_gateway::store_installation::{
        execute, install_gateway_store_v1, GatewayStoreInstallationCommandErrorV1,
        GatewayStoreInstallationErrorV1, OwnerStoreInstallationV1,
    };
    use pos_core::{
        deletion_receipt, EventStore, Hash, KeyDestructionRequestV1, KeyRegistrationV1,
        KeyRegistryErrorV1, KeyRegistryStateV1,
    };
    use pos_crypto::key_roles::SigningKeyMaterial;
    use pos_local_erasure_loader::credentials::CredentialErrorV1;
    use pos_local_erasure_loader::revocation_signer::GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME;
    use pos_store::sqlite::SqliteStore;

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    const NAMESPACE: &str = ".pigloros-store-namespace-v1";

    /// A private directory with an ordinary `SqliteStore` main file in WAL
    /// mode, closed, with the private file modes installation requires.
    struct Store {
        directory: tempfile::TempDir,
    }

    impl Store {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let directory = tempfile::tempdir()?;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
            let store = Self { directory };
            drop(SqliteStore::open(&store.path())?);
            for name in ["main.db", "main.db-wal", "main.db-shm"] {
                let path = store.directory.path().join(name);
                if path.exists() {
                    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
                }
            }
            Ok(store)
        }

        fn path(&self) -> String {
            self.directory
                .path()
                .join("main.db")
                .to_string_lossy()
                .into_owned()
        }

        fn child(&self) -> PathBuf {
            self.directory.path().join(NAMESPACE)
        }
    }

    fn signer(label: u8) -> SigningKeyMaterial {
        SigningKeyMaterial::from_seed(&[label; 32])
    }

    fn registration(epoch: u64, label: u8) -> KeyRegistrationV1 {
        let key = signer(label);
        KeyRegistrationV1::new(
            gateway_revocation_signer_identity_v1(epoch),
            key.material_digest(),
            Some(key.public_verification_key()),
        )
    }

    /// The key registry of a store whose child has been removed again.
    fn registry_after_removing_child(
        store: &Store,
    ) -> Result<KeyRegistryStateV1, Box<dyn std::error::Error>> {
        if store.child().exists() {
            fs::remove_dir_all(store.child())?;
        }
        Ok(SqliteStore::open(&store.path())?
            .load_key_registry()?
            .ok_or("no registry")?)
    }

    fn registered(registry: &KeyRegistryStateV1, epoch: u64, label: u8) -> bool {
        registry
            .key_record(gateway_revocation_signer_identity_v1(epoch))
            .is_some_and(|record| {
                record.private_material_digest == Some(signer(label).material_digest())
            })
    }

    /// Whether the store holds no key registry yet.
    fn registry_untouched(store: &Store) -> Result<bool, Box<dyn std::error::Error>> {
        Ok(SqliteStore::open(&store.path())?
            .load_key_registry()?
            .is_none())
    }

    fn lock_refused(result: &Result<OwnerStoreInstallationV1, GatewayStoreInstallationErrorV1>) {
        assert!(matches!(
            result,
            Err(GatewayStoreInstallationErrorV1::ModeLock(
                GatewayModeErrorV1::StoreLockUnavailable
            ))
        ));
    }

    fn store_refused(result: Result<OwnerStoreInstallationV1, GatewayStoreInstallationErrorV1>) {
        let Err(GatewayStoreInstallationErrorV1::Store(error)) = result else {
            std::panic::resume_unwind(Box::new("expected the store installation refusal"));
        };
        assert_eq!(
            error.to_string(),
            "storage error: protected store installation unavailable"
        );
    }

    #[test]
    fn a_store_is_installed_once_and_the_sibling_lock_is_released() -> TestResult {
        let store = Store::new()?;
        assert_eq!(
            install_gateway_store_v1(&store.path(), &signer(1))?,
            OwnerStoreInstallationV1::Installed
        );
        assert!(store.child().is_dir());
        assert_eq!(fs::read_dir(store.child())?.count(), 3);
        drop(GatewayModeStoreLockV1::exclusive(&store.path())?);
        assert_eq!(
            install_gateway_store_v1(&store.path(), &signer(1))?,
            OwnerStoreInstallationV1::AlreadyInstalled
        );
        drop(GatewayModeStoreLockV1::exclusive(&store.path())?);
        Ok(())
    }

    #[test]
    fn a_held_sibling_lock_refuses_installation_before_the_child() -> TestResult {
        let store = Store::new()?;
        let serving = GatewayModeStoreLockV1::shared(&store.path())?;
        lock_refused(&install_gateway_store_v1(&store.path(), &signer(1)));
        drop(serving);
        let migrating = GatewayModeStoreLockV1::exclusive(&store.path())?;
        lock_refused(&install_gateway_store_v1(&store.path(), &signer(1)));
        drop(migrating);
        assert!(!store.child().exists());
        assert_eq!(
            install_gateway_store_v1(&store.path(), &signer(1))?,
            OwnerStoreInstallationV1::Installed
        );
        Ok(())
    }

    #[test]
    fn a_store_refusal_leaves_no_child_and_releases_the_lock() -> TestResult {
        let store = Store::new()?;
        let main = store.directory.path().join("main.db");
        fs::set_permissions(&main, fs::Permissions::from_mode(0o640))?;
        store_refused(install_gateway_store_v1(&store.path(), &signer(1)));
        assert!(!store.child().exists());
        assert!(registry_untouched(&store)?);
        drop(GatewayModeStoreLockV1::exclusive(&store.path())?);

        // A symlinked main path shares the store's sibling lock, but the
        // installation does not follow it.
        fs::set_permissions(&main, fs::Permissions::from_mode(0o600))?;
        let alias = store.directory.path().join("alias.db");
        symlink(&main, &alias)?;
        store_refused(install_gateway_store_v1(
            &alias.to_string_lossy(),
            &signer(1),
        ));
        assert!(!store.child().exists());
        assert!(registry_untouched(&store)?);

        // A trailing slash after the main file takes its lock but names no
        // main basename.
        store_refused(install_gateway_store_v1(
            &format!("{}/", store.path()),
            &signer(1),
        ));
        assert!(!store.child().exists());

        // A directory path names no store, so it has no sibling lock.
        lock_refused(&install_gateway_store_v1(
            &format!("{}/", store.directory.path().to_string_lossy()),
            &signer(1),
        ));
        assert!(!store.child().exists());
        Ok(())
    }

    #[test]
    fn an_ordinary_open_of_an_installed_store_is_refused_under_the_sibling_lock() -> TestResult {
        let store = Store::new()?;
        assert_eq!(
            install_gateway_store_v1(&store.path(), &signer(1))?,
            OwnerStoreInstallationV1::Installed
        );
        // The shared sibling lock models a Gateway composed without the
        // profile; its ordinary open still meets the protected subtree.
        let serving = GatewayModeStoreLockV1::shared(&store.path())?;
        let Err(error) = SqliteStore::open(&store.path()) else {
            std::panic::resume_unwind(Box::new("expected the ordinary open refusal"));
        };
        assert!(error.to_string().contains("protected namespace"));
        drop(serving);
        Ok(())
    }

    fn credentials(bytes: &[u8]) -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
        let directory = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let file = directory
            .path()
            .join(GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME);
        fs::write(&file, bytes)?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o400))?;
        Ok(directory)
    }

    fn command(path: &str) -> Result<String, GatewayStoreInstallationCommandErrorV1> {
        let directory = credentials(&[1; 32]).map_err(|_| CredentialErrorV1::Unavailable)?;
        execute(&[path.to_owned()], Some(directory.path()))
    }

    #[test]
    fn the_command_installs_once_and_reports_each_outcome() -> TestResult {
        let store = Store::new()?;
        assert_eq!(command(&store.path())?, "Owner store installed");
        assert!(store.child().is_dir());
        assert_eq!(command(&store.path())?, "Owner store already installed");
        Ok(())
    }

    #[test]
    fn the_command_refuses_unsafe_and_held_stores_with_closed_errors() -> TestResult {
        let store = Store::new()?;
        let missing = store.directory.path().join("missing.db");
        let Err(GatewayStoreInstallationCommandErrorV1::Installation(
            GatewayStoreInstallationErrorV1::Store(_),
        )) = command(&missing.to_string_lossy())
        else {
            std::panic::resume_unwind(Box::new("expected the installation refusal"));
        };
        assert!(!store.child().exists());
        let serving = GatewayModeStoreLockV1::shared(&store.path())?;
        assert!(matches!(
            command(&store.path()),
            Err(GatewayStoreInstallationCommandErrorV1::Installation(
                GatewayStoreInstallationErrorV1::ModeLock(GatewayModeErrorV1::StoreLockUnavailable)
            ))
        ));
        drop(serving);
        Ok(())
    }

    #[test]
    fn the_command_takes_exactly_one_path() {
        for arguments in [vec![], vec!["a".to_owned(), "b".to_owned()]] {
            assert!(matches!(
                execute(&arguments, None),
                Err(GatewayStoreInstallationCommandErrorV1::Usage)
            ));
        }
        assert_eq!(
            GatewayStoreInstallationCommandErrorV1::Usage.to_string(),
            "Usage: piglor-gateway install-owner-store <sqlite-path>"
        );
    }

    #[test]
    fn installation_registers_the_gateway_signer_at_epoch_one() -> TestResult {
        let store = Store::new()?;
        install_gateway_store_v1(&store.path(), &signer(1))?;
        let registry = registry_after_removing_child(&store)?;
        assert!(registered(&registry, 1, 1));
        assert_eq!(
            registry
                .active_key(
                    &gateway_revocation_signer_identity_v1(1).owner_id,
                    gateway_revocation_signer_identity_v1(1).role
                )
                .map(|record| record.identity),
            Some(gateway_revocation_signer_identity_v1(1))
        );
        Ok(())
    }

    #[test]
    fn a_rerun_on_an_installed_store_registers_nothing() -> TestResult {
        let store = Store::new()?;
        install_gateway_store_v1(&store.path(), &signer(1))?;
        assert_eq!(
            install_gateway_store_v1(&store.path(), &signer(2))?,
            OwnerStoreInstallationV1::AlreadyInstalled
        );
        let registry = registry_after_removing_child(&store)?;
        assert!(registered(&registry, 1, 1));
        assert!(!registered(&registry, 1, 2));
        Ok(())
    }

    #[test]
    fn a_failed_precondition_registers_nothing_and_a_rerun_is_safe() -> TestResult {
        let store = Store::new()?;
        let main = store.directory.path().join("main.db");
        fs::set_permissions(&main, fs::Permissions::from_mode(0o640))?;
        store_refused(install_gateway_store_v1(&store.path(), &signer(1)));
        assert!(registry_untouched(&store)?);
        fs::set_permissions(&main, fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            install_gateway_store_v1(&store.path(), &signer(1))?,
            OwnerStoreInstallationV1::Installed
        );
        assert!(registered(&registry_after_removing_child(&store)?, 1, 1));
        assert!(matches!(
            install_gateway_store_v1(&store.path(), &signer(2)),
            Err(GatewayStoreInstallationErrorV1::Registry(
                KeyRegistryErrorV1::IdentityConflict
            ))
        ));
        assert!(!store.child().exists());
        assert_eq!(
            install_gateway_store_v1(&store.path(), &signer(1))?,
            OwnerStoreInstallationV1::Installed
        );
        Ok(())
    }

    #[test]
    fn a_non_wal_main_file_registers_nothing() -> TestResult {
        let store = Store::new()?;
        let connection = rusqlite::Connection::open(store.path())?;
        connection.pragma_update(None, "journal_mode", "DELETE")?;
        drop(connection);
        store_refused(install_gateway_store_v1(&store.path(), &signer(1)));
        assert!(registry_untouched(&store)?);
        Ok(())
    }

    fn seeded_registry(
        store: &Store,
        epoch: u64,
        label: u8,
    ) -> Result<KeyRegistryStateV1, Box<dyn std::error::Error>> {
        let mut registry = KeyRegistryStateV1::new();
        registry.register_key(registration(epoch, label))?;
        SqliteStore::open(&store.path())?.save_key_registry(&registry)?;
        Ok(registry)
    }

    #[test]
    fn the_signer_registers_at_the_active_epoch() -> TestResult {
        let store = Store::new()?;
        seeded_registry(&store, 2, 3)?;
        assert!(matches!(
            install_gateway_store_v1(&store.path(), &signer(1)),
            Err(GatewayStoreInstallationErrorV1::Registry(
                KeyRegistryErrorV1::IdentityConflict
            ))
        ));
        assert_eq!(
            install_gateway_store_v1(&store.path(), &signer(3))?,
            OwnerStoreInstallationV1::Installed
        );
        let registry = registry_after_removing_child(&store)?;
        assert!(registered(&registry, 2, 3));
        assert!(registry
            .key_record(gateway_revocation_signer_identity_v1(1))
            .is_none());
        Ok(())
    }

    #[test]
    fn a_destroyed_active_epoch_refuses_a_stale_registration() -> TestResult {
        let store = Store::new()?;
        let mut registry = seeded_registry(&store, 2, 3)?;
        let request = KeyDestructionRequestV1 {
            identity: gateway_revocation_signer_identity_v1(2),
            expected_material_digest: signer(3).material_digest(),
            authorization_digest: Hash::from_bytes([9; 32]),
        };
        let mut sqlite = SqliteStore::open(&store.path())?;
        registry.begin_key_destruction(request)?;
        sqlite.save_key_registry(&registry)?;
        registry.complete_key_destruction(request, deletion_receipt(&request))?;
        sqlite.save_key_registry(&registry)?;
        drop(sqlite);
        let Err(GatewayStoreInstallationErrorV1::Registry(KeyRegistryErrorV1::StaleEpoch {
            requested,
            active,
            ..
        })) = install_gateway_store_v1(&store.path(), &signer(1))
        else {
            std::panic::resume_unwind(Box::new("expected the stale epoch refusal"));
        };
        assert_eq!((requested, active), (1, 2));
        assert!(!store.child().exists());
        Ok(())
    }

    #[test]
    fn a_missing_main_file_is_never_created_by_registration() -> TestResult {
        let store = Store::new()?;
        let missing = store.directory.path().join("missing.db");
        store_refused(install_gateway_store_v1(
            &missing.to_string_lossy(),
            &signer(1),
        ));
        assert!(!missing.exists());
        Ok(())
    }

    #[test]
    fn the_command_refuses_an_unusable_signer_credential_before_the_store() -> TestResult {
        let store = Store::new()?;
        let arguments = [store.path()];
        assert!(matches!(
            execute(&arguments, None),
            Err(GatewayStoreInstallationCommandErrorV1::Credential(
                CredentialErrorV1::Unavailable
            ))
        ));
        let empty = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        assert!(matches!(
            execute(&arguments, Some(empty.path())),
            Err(GatewayStoreInstallationCommandErrorV1::Credential(
                CredentialErrorV1::Invalid
            ))
        ));
        let oversized = credentials(&[1; 33])?;
        assert!(matches!(
            execute(&arguments, Some(oversized.path())),
            Err(GatewayStoreInstallationCommandErrorV1::Credential(
                CredentialErrorV1::Invalid
            ))
        ));
        let short = credentials(&[1; 31])?;
        assert!(matches!(
            execute(&arguments, Some(short.path())),
            Err(GatewayStoreInstallationCommandErrorV1::SignerSeed)
        ));
        assert!(!store.child().exists());
        assert_eq!(
            GatewayStoreInstallationCommandErrorV1::SignerSeed.to_string(),
            "the Gateway signer credential is not a 32-byte seed"
        );
        Ok(())
    }

    #[test]
    fn the_gateway_signer_identity_is_compiled_in() {
        let identity = gateway_revocation_signer_identity_v1(7);
        assert_eq!(identity.owner_id.as_str(), "piglor-gateway");
        assert_eq!(identity.epoch, 7);
        assert_eq!(identity.role, pos_core::KeyRoleV1::TimelineIntegritySigning);
    }
}
