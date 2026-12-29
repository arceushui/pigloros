//! The Gateway's export signing key: owner `piglor-gateway`, key role
//! `ExportManifestSigning`.
//!
//! `serve --require-export-signer` loads the seed credential
//! `pigloros.gateway-export-signer` after the store opens and before it listens, and
//! refuses to start unless it is the key registry's active export key. A `serve` without
//! a database file makes a key in memory and registers it there; the key ends with the
//! process. A `serve` of a database without the flag holds no key, and never registers one.
//!
//! `piglor-gateway provision-export-signer <sqlite-path>` registers the key of its unit's
//! credential while the Gateway is stopped, at epoch 1 or, for a new seed, at the next
//! epoch, and prints the public key in the form `piglor-ledger verify --pubkey` takes.
//! The seed is never printed and no error holds any of it.

use std::{io, path::Path, sync::Arc};

use pos_core::{
    subject_exports_timeline, KeyIdentityV1, KeyRegistrationV1, KeyRegistryErrorV1,
    KeyRegistrySigningPortV1, KeyRegistryStateV1, KeyRoleV1, OwnerIdV1, PublicKey, Signature,
};
use pos_crypto::key_roles::{sign_for_registered_role, SigningKeyMaterial};
use pos_runtime::{export_manifest_signature_payload_v1, ErasureExecutionHostV1};
use rand::RngExt as _;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    gateway_signer::GATEWAY_SIGNER_OWNER_ID, local_principal::local_gateway,
    mode_profile::GatewayModeBindingV1, startup::erasure_host_failure,
    subject_export::SUBJECT_EXPORTS_TIMELINE_NAME, Gateway, OwnTracksOwnerKey,
    PositiveRegistrationV1,
};

/// The owner id of the export key, `piglor-gateway`, as a public key line writes it.
#[cfg(target_os = "linux")]
const OWNER_BASE64URL: &str = "cGlnbG9yLWdhdGV3YXk";

/// Why a seed is not the Gateway's export key.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ExportSignerErrorV1 {
    /// The registry holds no active export key.
    #[error(
        "the store has no active export signing key; run provision-export-signer while the \
         Gateway is stopped"
    )]
    NotProvisioned,
    /// The registry's active export key is another one, or may not sign.
    #[error("the export signer credential is not the store's active export signing key: {0}")]
    Refused(KeyRegistryErrorV1),
}

/// The Gateway's export signing key, checked against the store's key registry.
pub struct ExportSignerV1 {
    identity: KeyIdentityV1,
    material: SigningKeyMaterial,
}

impl ExportSignerV1 {
    /// The signer of the Ed25519 `seed`, when it is the active export key of `registry`.
    ///
    /// # Errors
    /// Returns `NotProvisioned` for a registry without an active export key, and `Refused`
    /// when the registry does not authorize the seed's key as that one.
    pub fn from_registered_seed(
        seed: &[u8; 32],
        registry: &KeyRegistryStateV1,
    ) -> Result<Self, ExportSignerErrorV1> {
        let material = SigningKeyMaterial::from_seed(seed);
        registry
            .active_key(&export_signer_owner(), KeyRoleV1::ExportManifestSigning)
            .ok_or(ExportSignerErrorV1::NotProvisioned)
            .and_then(|record| {
                registry
                    .clone()
                    .with_signing_authorization(
                        record.identity,
                        material.material_digest(),
                        material.public_verification_key(),
                        || record.identity,
                    )
                    .map_err(ExportSignerErrorV1::Refused)
            })
            .map(|identity| Self { identity, material })
    }

    /// The registered identity of the key.
    #[must_use]
    pub const fn identity(&self) -> KeyIdentityV1 {
        self.identity
    }

    /// The public key that verifies what this key signs.
    #[must_use]
    pub const fn public_verification_key(&self) -> PublicKey {
        self.material.public_verification_key()
    }

    /// Sign the export manifest with `manifest_digest`, as this key.
    ///
    /// The signature binds the key's owner, role and epoch.
    ///
    /// # Errors
    /// The refusal of `registry` when it does not authorize this key now.
    pub fn sign_export_manifest<R: KeyRegistrySigningPortV1>(
        &self,
        registry: &mut R,
        manifest_digest: [u8; 32],
    ) -> Result<Signature, KeyRegistryErrorV1> {
        let payload = export_manifest_signature_payload_v1(manifest_digest);
        sign_for_registered_role(registry, &self.material, self.identity, &payload)
    }
}

impl Gateway {
    /// This Gateway holding the export key of its serve, if it has one.
    #[must_use]
    pub fn with_export_signer(mut self, signer: Option<ExportSignerV1>) -> Self {
        self.subject_exports.signer = signer.map(Arc::new);
        self
    }

    /// The export signing key this Gateway holds, if any.
    #[must_use]
    pub fn export_signer(&self) -> Option<&ExportSignerV1> {
        self.subject_exports.signer.as_deref()
    }
}

/// [`local_gateway`] holding the export key of its serve, if it has one.
///
/// # Errors
/// The errors of [`local_gateway`].
pub fn local_signing_gateway(
    host: ErasureExecutionHostV1,
    owntracks_owner_key: Option<&OwnTracksOwnerKey>,
    mode: &GatewayModeBindingV1,
    (registration, signer): (PositiveRegistrationV1, Option<ExportSignerV1>),
) -> io::Result<Gateway> {
    local_gateway(host, owntracks_owner_key, mode, registration)
        .map(|gateway| gateway.with_export_signer(signer))
}

/// The export key a serve holds, if it holds one.
///
/// A serve takes it after its store opened and before it listens: the key of `required`,
/// the unit's credential directory of `--require-export-signer`, else a key made now for
/// a store `in_memory`, else none.
///
/// # Errors
/// Returns an error when the required key cannot be loaded or is not the registry's active
/// export key, or when the key of a store in memory cannot be registered.
pub fn serve_export_signer(
    host: &mut ErasureExecutionHostV1,
    in_memory: bool,
    required: Option<&Path>,
) -> io::Result<Option<ExportSignerV1>> {
    match required {
        Some(directory) => load_export_signer(host, directory).map(Some),
        None if in_memory => ephemeral_export_signer(host).map(Some),
        None => Ok(None),
    }
}

/// The export key's credential name, if a serving unit's directory holds it beside its
/// other credentials.
#[cfg(target_os = "linux")]
pub(crate) fn served_export_signer_name(directory: &Path) -> Option<&'static str> {
    let name = pos_local_erasure_loader::GATEWAY_EXPORT_SIGNER_CREDENTIAL_NAME;
    directory
        .join(name)
        .symlink_metadata()
        .is_ok()
        .then_some(name)
}

fn export_signer_owner() -> OwnerIdV1 {
    OwnerIdV1::from_static(GATEWAY_SIGNER_OWNER_ID)
}

/// `registry` with `material` as the active export key: at its epoch if it is that key
/// already, else at the epoch after the highest one.
fn registered(
    registry: &KeyRegistryStateV1,
    material: &SigningKeyMaterial,
) -> Result<(KeyIdentityV1, KeyRegistryStateV1), KeyRegistryErrorV1> {
    let owner = export_signer_owner();
    let role = KeyRoleV1::ExportManifestSigning;
    let epoch = registry
        .active_key(&owner, role)
        .filter(|record| record.private_material_digest == Some(material.material_digest()))
        .map_or_else(
            || {
                registry
                    .highest_epoch(&owner, role)
                    .unwrap_or_default()
                    .saturating_add(1)
            },
            |record| record.identity.epoch,
        );
    let identity = KeyIdentityV1::new(owner, role, epoch);
    let mut next = registry.clone();
    next.register_key(KeyRegistrationV1::new(
        identity,
        material.material_digest(),
        Some(material.public_verification_key()),
    ))
    .map(|_| (identity, next))
}

/// The key registry of `host`'s store.
fn host_registry(host: &mut ErasureExecutionHostV1) -> io::Result<KeyRegistryStateV1> {
    host.read_sender()
        .and_then(|mut reads| reads.key_registry())
        .map(Option::unwrap_or_default)
        .map_err(erasure_host_failure)
}

/// A new export key, registered in `host`'s store.
fn ephemeral_export_signer(host: &mut ErasureExecutionHostV1) -> io::Result<ExportSignerV1> {
    let mut seed = Zeroizing::new([0; 32]);
    rand::rng().fill(&mut *seed);
    let material = SigningKeyMaterial::from_seed(&seed);
    host_registry(host)
        .and_then(|registry| registered(&registry, &material).map_err(io::Error::other))
        .and_then(|(identity, next)| {
            let fence = subject_exports_timeline();
            host.command_sender()
                .and_then(|mut commands| {
                    commands
                        .open_root_timeline(fence, SUBJECT_EXPORTS_TIMELINE_NAME)
                        .and_then(|_| commands.save_key_registry(fence, &next))
                })
                .map_err(erasure_host_failure)
                .map(|()| ExportSignerV1 { identity, material })
        })
}

/// The seed of the export signer credential in `credential_directory`.
#[cfg(target_os = "linux")]
fn credential_seed(credential_directory: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    pos_local_erasure_loader::export_signer::read_export_signer_seed(
        credential_directory,
        rustix::process::geteuid().as_raw(),
    )
    .map_err(io::Error::other)
}

/// The signer of the credential in `credential_directory`, checked against the registry
/// of `host`'s store. Only Linux has systemd credentials.
fn load_export_signer(
    host: &mut ErasureExecutionHostV1,
    credential_directory: &Path,
) -> io::Result<ExportSignerV1> {
    #[cfg(target_os = "linux")]
    {
        credential_seed(credential_directory).and_then(|seed| {
            host_registry(host).and_then(|registry| {
                ExportSignerV1::from_registered_seed(&seed, &registry).map_err(io::Error::other)
            })
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        drop((host, credential_directory));
        Err(io::Error::other(
            "--require-export-signer requires Linux systemd credentials",
        ))
    }
}

/// `provision-export-signer <sqlite-path>`: register the export key of the credential in
/// `credential_directory` in the store at `sqlite_path`, and return its public key line.
///
/// The store is one that a `serve` has bound, and the Gateway must be stopped: the
/// command takes the store's mode lock exclusively. Running it again with the same seed
/// changes nothing. A new seed gets the next epoch, and the registry then refuses to sign
/// with the earlier key, which is not marked destroyed.
///
/// # Errors
/// Returns an error for an unusable credential, a path that names no bound store, a
/// running Gateway, a seed that was an earlier key, or a store that cannot be written.
#[cfg(target_os = "linux")]
pub fn provision_export_signer(
    sqlite_path: &str,
    credential_directory: &Path,
) -> io::Result<String> {
    credential_seed(credential_directory).and_then(|seed| {
        let material = SigningKeyMaterial::from_seed(&seed);
        register_offline(sqlite_path, &material)
            .map(|identity| public_key_line(identity, material.public_verification_key()))
    })
}

/// Register `material` under the exclusive mode lock of the store at `sqlite_path`. A
/// path that names no file is refused first, so nothing is created for it.
#[cfg(target_os = "linux")]
fn register_offline(sqlite_path: &str, material: &SigningKeyMaterial) -> io::Result<KeyIdentityV1> {
    use crate::mode_profile::{GatewayModeErrorV1, GatewayModeStoreLockV1};

    Path::new(sqlite_path)
        .is_file()
        .then_some(())
        .ok_or(GatewayModeErrorV1::Store(
            pos_core::GatewayModeBindingErrorV1::Unbound,
        ))
        .and_then(|()| GatewayModeStoreLockV1::exclusive(sqlite_path))
        .map_err(io::Error::other)
        .and_then(|lock| {
            let identity = register_bound(sqlite_path, material);
            drop(lock);
            identity
        })
}

/// Register `material` in the bound store at `sqlite_path`.
#[cfg(target_os = "linux")]
fn register_bound(sqlite_path: &str, material: &SigningKeyMaterial) -> io::Result<KeyIdentityV1> {
    use pos_core::EventStore as _;

    pos_store::sqlite::SqliteStore::open(sqlite_path)
        .map_err(io::Error::other)
        .and_then(|mut store| {
            crate::mode_profile::attach_offline_writer_v1(&mut store)
                .map_err(io::Error::other)
                .and_then(|_| store.load_key_registry().map_err(io::Error::other))
                .and_then(|registry| {
                    registered(&registry.unwrap_or_default(), material).map_err(io::Error::other)
                })
                .and_then(|(identity, next)| {
                    store
                        .save_key_registry(&next)
                        .map(|()| identity)
                        .map_err(io::Error::other)
                })
        })
}

/// `BASE64URL-OWNER/ROLE-CODE/EPOCH=HEX`, the trust anchor of `identity`'s public key.
#[cfg(target_os = "linux")]
fn public_key_line(identity: KeyIdentityV1, public_key: PublicKey) -> String {
    let hex = public_key
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat();
    format!(
        "{OWNER_BASE64URL}/{}/{}={hex}",
        identity.role.code(),
        identity.epoch
    )
}

#[cfg(target_os = "linux")]
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
