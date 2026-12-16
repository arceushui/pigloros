#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! Gateway offline store installation command.
//!
//! It takes the sibling mode lock exclusively and nonblocking,
//! holds it through the step, and runs the pos-store quiescent installation.
//! A Gateway composed without the profile, or another installer, holds that
//! lock, so contention refuses before anything is created. This command is
//! available only in tests and `test-support` builds.

use pos_core::CoreError;
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
pub use pos_store::owner_store_installation::OwnerStoreInstallationV1;

use crate::mode_profile::{GatewayModeErrorV1, GatewayModeStoreLockV1};

/// Closed failures of the Gateway store installation command.
#[derive(Debug, thiserror::Error)]
pub enum GatewayStoreInstallationErrorV1 {
    /// The sibling mode lock is held by another process or cannot be taken.
    #[error(transparent)]
    ModeLock(#[from] GatewayModeErrorV1),
    /// The quiescent installation refused; nothing was replaced.
    #[error(transparent)]
    Store(#[from] CoreError),
}

/// Install the store at `sqlite_path` for profile composition.
///
/// The operator asserts that no participant or ordinary process has the store
/// open. `sqlite_path` names the main file directly, in an absolute private
/// database directory; the installation refuses a symlinked main file and a
/// path without an absolute directory. The sibling mode lock is released when
/// the call returns; its lock file, which `GatewayModeStoreLockV1` creates,
/// stays beside the store whether or not the installation succeeds.
///
/// # Errors
/// Returns [`GatewayStoreInstallationErrorV1::ModeLock`] while any other
/// holder has the sibling mode lock or when it cannot be taken, and
/// [`GatewayStoreInstallationErrorV1::Store`] with the fixed pos-store
/// refusal for any failed installation precondition or step.
pub fn install_gateway_store_v1(
    sqlite_path: &str,
) -> Result<OwnerStoreInstallationV1, GatewayStoreInstallationErrorV1> {
    let _installing = GatewayModeStoreLockV1::exclusive(sqlite_path)?;
    // A path without a directory gives an empty one, which the installation
    // refuses as not absolute.
    let (directory, main) = sqlite_path.rsplit_once('/').unwrap_or(("", sqlite_path));
    Ok(install_owner_store_namespace_v1(
        std::path::Path::new(directory),
        main,
    )?)
}

/// Closed failures of one `install-owner-store` command.
#[derive(Debug, thiserror::Error)]
pub enum GatewayStoreInstallationCommandErrorV1 {
    /// The arguments are not exactly one store path.
    #[error("Usage: piglor-gateway install-owner-store <sqlite-path>")]
    Usage,
    /// The installation refused.
    #[error(transparent)]
    Installation(#[from] GatewayStoreInstallationErrorV1),
}

/// Execute one `install-owner-store <sqlite-path>` command and return its
/// terminal output.
///
/// # Errors
/// Returns [`GatewayStoreInstallationCommandErrorV1::Usage`] for any other
/// arguments and the installation's refusal otherwise.
pub fn execute(arguments: &[String]) -> Result<String, GatewayStoreInstallationCommandErrorV1> {
    let [sqlite_path] = arguments else {
        return Err(GatewayStoreInstallationCommandErrorV1::Usage);
    };
    let installation = install_gateway_store_v1(sqlite_path)?;
    Ok(match installation {
        OwnerStoreInstallationV1::Installed => "Owner store installed",
        OwnerStoreInstallationV1::AlreadyInstalled => "Owner store already installed",
    }
    .to_owned())
}
