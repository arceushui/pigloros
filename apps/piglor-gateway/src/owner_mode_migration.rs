#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! `migrate-mode` over an installed owner store.
//!
//! The command selects this form explicitly; the presence of a coordination
//! child never does. It takes the store's in-child mode lock exclusively and
//! no consent lease, opens the qualified store, changes the binding through
//! the guarded host view and closes the store by managed disposal. The mode
//! lock is then held until the process exits.
//! This module is available only in tests and `test-support` builds.

use std::sync::Arc;

use pos_store::{
    owner_store_binding::OwnerStoreContextV1,
    owner_store_composition::{OwnerStoreCompositionErrorV1, OwnerStoreRootGuardV1},
    owner_store_mode_lock::OwnerStoreModeLockKindV1,
    sqlite::qualified_host_store::QualifiedHostStoreV1,
};

use crate::{
    mode_profile::{GatewayModeErrorV1, GatewayModeMigrationV1, GatewayModeProfileIdV1},
    profile_serve::split_store_path,
};

/// Why the owner store's mode did not change. Every text is fixed and carries
/// no store path.
#[derive(Debug, thiserror::Error)]
pub enum OwnerStoreModeMigrationErrorV1 {
    /// The store path has no absolute directory or no file name.
    #[error("the owner store path must be an absolute file path")]
    StorePath,
    /// The store's mode lock or open refused.
    #[error(transparent)]
    Store(#[from] OwnerStoreCompositionErrorV1),
    /// The profile, the Local Principal or the store's binding refused.
    #[error(transparent)]
    Mode(#[from] GatewayModeErrorV1),
}

/// Run `migrate-mode --owner-store <path> --from <id> --to <id>`.
///
/// Returns the operator audit line, as
/// [`crate::mode_profile::migrate_gateway_mode_v1`] does for a store served
/// without the owner-store profile.
///
/// # Errors
/// Returns the first refusal; the binding is unchanged.
pub fn migrate_owner_store_gateway_mode_v1(
    sqlite_path: &str,
    from: GatewayModeProfileIdV1,
    to: GatewayModeProfileIdV1,
) -> Result<String, OwnerStoreModeMigrationErrorV1> {
    let migration = GatewayModeMigrationV1::authorize(from, to)?;
    let (directory, main) =
        split_store_path(sqlite_path).ok_or(OwnerStoreModeMigrationErrorV1::StorePath)?;
    let composed = OwnerStoreRootGuardV1::lock_lease_free(
        directory,
        main,
        OwnerStoreModeLockKindV1::Exclusive,
    )?
    .open(Arc::new(OwnerStoreContextV1::default()))
    .map_err(|refusal| refusal.error)?;
    let mut view = QualifiedHostStoreV1::new(composed.store, std::thread::sleep);
    let audit = migration.apply(&mut view);
    // The binding is already decided; a refused close keeps the connection
    // until the command's process exits.
    let _closed = view.close();
    audit.map_err(OwnerStoreModeMigrationErrorV1::Mode)
}
