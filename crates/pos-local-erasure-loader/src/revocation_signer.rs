//! The Gateway revocation signer, loaded from a protected credential.
//!
//! The credential is named `pigloros.gateway-revocation-signer` and holds a raw 32-byte
//! Ed25519 seed. It belongs to the Gateway serve credential directory, whose exact name set
//! the caller opens. The registered identity must be the active, undestroyed signing key of
//! the store registry for exactly that seed, so a higher active epoch refuses the load.

use pos_core::{EventStore, KeyIdentityV1, KeyRegistryStateV1};
use pos_runtime::{GatewayRevocationSignerErrorV1, GatewayRevocationSignerV1};
use thiserror::Error;

use crate::credentials::{CredentialErrorV1, ExactCredentialsV1};

pub const GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME: &str = "pigloros.gateway-revocation-signer";

pub const GATEWAY_REVOCATION_SIGNER_SEED_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum GatewayRevocationSignerLoadErrorV1 {
    #[error("the store key registry cannot be read")]
    RegistryUnavailable,
    #[error("the revocation signer credential is unavailable or invalid")]
    Credential(CredentialErrorV1),
    #[error(transparent)]
    Signer(GatewayRevocationSignerErrorV1),
}

/// Build the signer of `identity` from the seed credential in `credentials`, checked
/// against the registry of `store`.
///
/// # Errors
/// Returns `RegistryUnavailable` when the store holds no readable registry,
/// `Credential` for a missing, unprotected or oversized credential, and `Signer` for a
/// seed that is not 32 bytes or that the registry does not authorize for `identity`.
pub fn load_gateway_revocation_signer(
    credentials: &ExactCredentialsV1,
    store: &(impl EventStore + ?Sized),
    identity: KeyIdentityV1,
) -> Result<GatewayRevocationSignerV1, GatewayRevocationSignerLoadErrorV1> {
    store
        .load_key_registry()
        .ok()
        .flatten()
        .ok_or(GatewayRevocationSignerLoadErrorV1::RegistryUnavailable)
        .and_then(|registry| {
            load_registered_gateway_revocation_signer(credentials, &registry, identity)
        })
}

/// Build the signer of `identity` from the seed credential in `credentials`, checked
/// against an already loaded `registry`.
///
/// # Errors
/// Returns `Credential` for a missing, unprotected or oversized credential, and `Signer`
/// for a seed that is not 32 bytes or that the registry does not authorize for `identity`.
pub fn load_registered_gateway_revocation_signer(
    credentials: &ExactCredentialsV1,
    registry: &KeyRegistryStateV1,
    identity: KeyIdentityV1,
) -> Result<GatewayRevocationSignerV1, GatewayRevocationSignerLoadErrorV1> {
    credentials
        .read(
            GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME,
            GATEWAY_REVOCATION_SIGNER_SEED_BYTES,
        )
        .map_err(GatewayRevocationSignerLoadErrorV1::Credential)
        .and_then(|seed| {
            GatewayRevocationSignerV1::from_registered_seed(identity, &seed, registry)
                .map_err(GatewayRevocationSignerLoadErrorV1::Signer)
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use pos_core::{
        deletion_receipt, KeyDestructionRequestV1, KeyRegistrationV1, KeyRegistryErrorV1,
        KeyRegistryStateV1, KeyRoleV1,
    };
    use pos_crypto::key_roles::SigningKeyMaterial;
    use pos_store::sqlite::SqliteStore;

    use super::*;
    use crate::credentials::open_exact_credentials;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn derived<const N: usize>(label: &str) -> [u8; N] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(label.as_bytes());
        hasher.update(&0_u64.to_le_bytes());
        let mut bytes = [0; N];
        hasher.finalize_xof().fill(&mut bytes);
        bytes
    }

    fn identity() -> KeyIdentityV1 {
        KeyIdentityV1::new("gateway", KeyRoleV1::TimelineIntegritySigning, 1)
    }

    fn uid() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn chmod(path: &Path, mode: u32) -> TestResult {
        Ok(fs::set_permissions(path, fs::Permissions::from_mode(mode))?)
    }

    fn registration(identity: KeyIdentityV1, seed: &[u8; 32]) -> KeyRegistrationV1 {
        let material = SigningKeyMaterial::from_seed(seed);
        KeyRegistrationV1::new(
            identity,
            material.material_digest(),
            Some(material.public_verification_key()),
        )
    }

    fn store_holding(registry: &KeyRegistryStateV1) -> TestResult<SqliteStore> {
        let mut store = SqliteStore::open_in_memory()?;
        store.save_key_registry(registry)?;
        Ok(store)
    }

    fn store_registering(seed: &[u8; 32]) -> TestResult<SqliteStore> {
        let mut registry = KeyRegistryStateV1::new();
        registry.register_key(registration(identity(), seed))?;
        store_holding(&registry)
    }

    fn credentials_holding(
        bytes: &[u8],
        mode: u32,
    ) -> TestResult<(tempfile::TempDir, ExactCredentialsV1)> {
        let directory = tempfile::tempdir()?;
        chmod(directory.path(), 0o700)?;
        let path = directory
            .path()
            .join(GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME);
        fs::write(&path, bytes)?;
        chmod(&path, mode)?;
        let credentials = open_exact_credentials(
            directory.path(),
            &[GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME],
            uid(),
        )?;
        Ok((directory, credentials))
    }

    fn refused(
        bytes: &[u8],
        mode: u32,
        store: &SqliteStore,
    ) -> TestResult<Option<GatewayRevocationSignerLoadErrorV1>> {
        let (_directory, credentials) = credentials_holding(bytes, mode)?;
        Ok(load_gateway_revocation_signer(&credentials, store, identity()).err())
    }

    #[test]
    fn a_registered_seed_loads_the_signer() -> TestResult {
        let seed = derived::<32>("loader registered seed");
        let store = store_registering(&seed)?;
        let (_directory, credentials) = credentials_holding(&seed, 0o400)?;
        assert!(load_gateway_revocation_signer(&credentials, &store, identity()).is_ok());
        Ok(())
    }

    #[test]
    fn a_missing_credential_is_unavailable() -> TestResult {
        let seed = derived::<32>("loader missing seed");
        let store = store_registering(&seed)?;
        let directory = tempfile::tempdir()?;
        chmod(directory.path(), 0o700)?;
        let credentials = open_exact_credentials(directory.path(), &[], uid())?;
        assert_eq!(
            load_gateway_revocation_signer(&credentials, &store, identity()).err(),
            Some(GatewayRevocationSignerLoadErrorV1::Credential(
                CredentialErrorV1::Unavailable
            ))
        );
        Ok(())
    }

    #[test]
    fn an_unprotected_or_oversized_credential_is_invalid() -> TestResult {
        let seed = derived::<32>("loader protected seed");
        let store = store_registering(&seed)?;
        let invalid = Some(GatewayRevocationSignerLoadErrorV1::Credential(
            CredentialErrorV1::Invalid,
        ));
        assert_eq!(refused(&seed, 0o600, &store)?, invalid);
        let oversized = derived::<33>("loader protected seed");
        assert_eq!(refused(&oversized, 0o400, &store)?, invalid);
        Ok(())
    }

    #[test]
    fn a_short_seed_is_refused_by_the_signer() -> TestResult {
        let seed = derived::<32>("loader short seed");
        let store = store_registering(&seed)?;
        assert_eq!(
            refused(&seed[..31], 0o400, &store)?,
            Some(GatewayRevocationSignerLoadErrorV1::Signer(
                GatewayRevocationSignerErrorV1::SeedLength
            ))
        );
        Ok(())
    }

    #[test]
    fn a_seed_the_registry_does_not_hold_is_refused() -> TestResult {
        let store = store_registering(&derived::<32>("loader registered other"))?;
        assert_eq!(
            refused(&derived::<32>("loader presented other"), 0o400, &store)?,
            Some(GatewayRevocationSignerLoadErrorV1::Signer(
                GatewayRevocationSignerErrorV1::Registry(KeyRegistryErrorV1::SigningKeyMismatch)
            ))
        );
        Ok(())
    }

    #[test]
    fn a_store_without_a_registry_is_unavailable() -> TestResult {
        let store = SqliteStore::open_in_memory()?;
        let error = refused(&derived::<32>("loader no registry"), 0o400, &store)?;
        assert_eq!(
            error,
            Some(GatewayRevocationSignerLoadErrorV1::RegistryUnavailable)
        );
        assert_eq!(
            GatewayRevocationSignerLoadErrorV1::RegistryUnavailable.to_string(),
            "the store key registry cannot be read"
        );
        Ok(())
    }

    #[test]
    fn an_inactive_or_destroyed_identity_is_refused() -> TestResult {
        let first = derived::<32>("loader epoch one");
        let second = derived::<32>("loader epoch two");
        let mut registry = KeyRegistryStateV1::new();
        registry.register_key(registration(identity(), &first))?;
        let later = KeyIdentityV1::new("gateway", KeyRoleV1::TimelineIntegritySigning, 2);
        registry.register_key(registration(later, &second))?;
        assert_eq!(
            refused(&first, 0o400, &store_holding(&registry)?)?,
            Some(GatewayRevocationSignerLoadErrorV1::Signer(
                GatewayRevocationSignerErrorV1::Registry(KeyRegistryErrorV1::InactiveKey)
            ))
        );
        let mut registry = KeyRegistryStateV1::new();
        registry.register_key(registration(identity(), &first))?;
        let mut store = store_holding(&registry)?;
        let request = KeyDestructionRequestV1 {
            identity: identity(),
            expected_material_digest: SigningKeyMaterial::from_seed(&first).material_digest(),
            authorization_digest: pos_core::Hash::from_bytes(derived::<32>("loader destruction")),
        };
        registry.begin_key_destruction(request)?;
        store.save_key_registry(&registry)?;
        registry.complete_key_destruction(request, deletion_receipt(&request))?;
        store.save_key_registry(&registry)?;
        assert_eq!(
            refused(&first, 0o400, &store)?,
            Some(GatewayRevocationSignerLoadErrorV1::Signer(
                GatewayRevocationSignerErrorV1::Registry(KeyRegistryErrorV1::Destroyed)
            ))
        );
        Ok(())
    }
}
