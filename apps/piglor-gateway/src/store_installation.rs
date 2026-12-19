#![cfg(all(target_os = "linux", any(test, feature = "test-support")))]
//! Gateway offline store installation command.
//!
//! It takes the sibling mode lock exclusively and nonblocking,
//! holds it through the step, and runs the pos-store quiescent installation.
//! A Gateway composed without the profile, or another installer, holds that
//! lock, so contention refuses before anything is created. It also registers
//! the Gateway revocation signer from its protected credential. This command
//! is available only in tests and `test-support` builds.

use std::path::Path;

use pos_core::{CoreError, EventStore, KeyRegistrationV1, KeyRegistryErrorV1, KeyRegistryStateV1};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_local_erasure_loader::credentials::{open_exact_credentials, CredentialErrorV1};
use pos_local_erasure_loader::revocation_signer::{
    GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME, GATEWAY_REVOCATION_SIGNER_SEED_BYTES,
};
use pos_store::owner_store_installation::install_owner_store_namespace_v1;
pub use pos_store::owner_store_installation::OwnerStoreInstallationV1;
use pos_store::protected_sqlite_namespace::refuse_reserved_path;
use pos_store::sqlite::SqliteStore;

use crate::gateway_signer::gateway_revocation_signer_identity_v1;
use crate::mode_profile::{GatewayModeErrorV1, GatewayModeStoreLockV1};

/// The epoch the installation registers the Gateway signer under.
const INSTALLED_SIGNER_EPOCH: u64 = 1;

/// Closed failures of the Gateway store installation command.
#[derive(Debug, thiserror::Error)]
pub enum GatewayStoreInstallationErrorV1 {
    /// The sibling mode lock is held by another process or cannot be taken.
    #[error(transparent)]
    ModeLock(#[from] GatewayModeErrorV1),
    /// The quiescent installation refused; nothing was replaced.
    #[error(transparent)]
    Store(#[from] CoreError),
    /// The signer registry refused the Gateway signer; nothing was registered.
    #[error(transparent)]
    Registry(#[from] KeyRegistryErrorV1),
}

/// Install the store at `sqlite_path` for profile composition and register
/// `signer` as the Gateway revocation signer at epoch 1.
///
/// The signer is registered before the namespace is created, because an
/// ordinary open is refused afterwards. A rerun on an installed store reports
/// "already installed" and registers nothing; a wrong signer there is caught
/// when the Gateway loads its signer. A refusal after the registration leaves
/// the registered signer, and a rerun with it registers again unchanged.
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
/// refusal for any failed installation precondition or step, and
/// [`GatewayStoreInstallationErrorV1::Registry`] when the registry refuses the
/// signer.
pub fn install_gateway_store_v1(
    sqlite_path: &str,
    signer: &SigningKeyMaterial,
) -> Result<OwnerStoreInstallationV1, GatewayStoreInstallationErrorV1> {
    let _installing = GatewayModeStoreLockV1::exclusive(sqlite_path)?;
    // A path without a directory gives an empty one, which the installation
    // refuses as not absolute.
    let (directory, main) = sqlite_path.rsplit_once('/').unwrap_or(("", sqlite_path));
    if awaits_registration(sqlite_path) {
        register_gateway_signer(sqlite_path, signer)?;
    }
    Ok(install_owner_store_namespace_v1(
        Path::new(directory),
        main,
    )?)
}

/// Whether `sqlite_path` is an existing file whose store has no protected
/// namespace yet, the only state in which an ordinary open can register.
fn awaits_registration(sqlite_path: &str) -> bool {
    let path = Path::new(sqlite_path);
    path.is_file() && refuse_reserved_path(path).is_ok()
}

/// Register `signer` in the store key registry under the Gateway identity.
fn register_gateway_signer(
    sqlite_path: &str,
    signer: &SigningKeyMaterial,
) -> Result<(), GatewayStoreInstallationErrorV1> {
    let mut store = SqliteStore::open(sqlite_path)?;
    let mut registry = store
        .load_key_registry()?
        .unwrap_or_else(KeyRegistryStateV1::new);
    registry.register_key(KeyRegistrationV1::new(
        gateway_revocation_signer_identity_v1(INSTALLED_SIGNER_EPOCH),
        signer.material_digest(),
        Some(signer.public_verification_key()),
    ))?;
    Ok(store.save_key_registry(&registry)?)
}

/// Closed failures of one `install-owner-store` command.
#[derive(Debug, thiserror::Error)]
pub enum GatewayStoreInstallationCommandErrorV1 {
    /// The arguments are not exactly one store path.
    #[error("Usage: piglor-gateway install-owner-store <sqlite-path>")]
    Usage,
    /// The signer credential is missing, unprotected or oversized.
    #[error(transparent)]
    Credential(#[from] CredentialErrorV1),
    /// The signer credential is not a 32-byte seed.
    #[error("the Gateway signer credential is not a 32-byte seed")]
    SignerSeed,
    /// The installation refused.
    #[error(transparent)]
    Installation(#[from] GatewayStoreInstallationErrorV1),
}

/// Execute one `install-owner-store <sqlite-path>` command and return its
/// terminal output.
///
/// `credential_directory`, when present, holds exactly the signer credential, which is read
/// and checked before the store is touched.
///
/// # Errors
/// Returns [`GatewayStoreInstallationCommandErrorV1::Usage`] for any other
/// arguments, `Credential` or `SignerSeed` for an unusable signer
/// credential, and the installation's refusal otherwise.
pub fn execute(
    arguments: &[String],
    credential_directory: Option<&Path>,
) -> Result<String, GatewayStoreInstallationCommandErrorV1> {
    let [sqlite_path] = arguments else {
        return Err(GatewayStoreInstallationCommandErrorV1::Usage);
    };
    let signer =
        signer_from_credential(credential_directory.ok_or(CredentialErrorV1::Unavailable)?)?;
    let installation = install_gateway_store_v1(sqlite_path, &signer)?;
    Ok(match installation {
        OwnerStoreInstallationV1::Installed => "Owner store installed",
        OwnerStoreInstallationV1::AlreadyInstalled => "Owner store already installed",
    }
    .to_owned())
}

/// The signing key of the one credential in `credential_directory`.
fn signer_from_credential(
    credential_directory: &Path,
) -> Result<SigningKeyMaterial, GatewayStoreInstallationCommandErrorV1> {
    let credentials = open_exact_credentials(
        credential_directory,
        &[GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME],
        rustix::process::geteuid().as_raw(),
    )?;
    let seed = credentials.read(
        GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME,
        GATEWAY_REVOCATION_SIGNER_SEED_BYTES,
    )?;
    <[u8; GATEWAY_REVOCATION_SIGNER_SEED_BYTES]>::try_from(seed.as_slice())
        .map(|seed| SigningKeyMaterial::from_seed(&seed))
        .map_err(|_| GatewayStoreInstallationCommandErrorV1::SignerSeed)
}
