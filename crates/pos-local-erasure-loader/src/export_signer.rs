//! The Gateway's export signing seed, read from its protected credential.
//!
//! The credential is named [`GATEWAY_EXPORT_SIGNER_CREDENTIAL_NAME`] and holds a raw
//! 32-byte Ed25519 seed. Its directory may hold the other credentials of the same unit.

use std::path::Path;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::credentials::{CredentialDirectoryV1, CredentialErrorV1};
use crate::{GATEWAY_EXPORT_SIGNER_CREDENTIAL_NAME, GATEWAY_EXPORT_SIGNER_SEED_BYTES};

/// Why the export signing seed cannot be read. No variant holds a byte of the credential.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ExportSignerSeedErrorV1 {
    #[error("the export signer credential is unavailable or invalid")]
    Credential(CredentialErrorV1),
    #[error("the export signer credential is not a 32-byte Ed25519 seed")]
    SeedLength,
}

/// Read the export signing seed from the credential directory of the service `service_uid`.
///
/// # Errors
/// Returns `Credential` for a missing, unprotected or oversized credential or directory,
/// and `SeedLength` for a shorter credential.
pub fn read_export_signer_seed(
    directory: &Path,
    service_uid: u32,
) -> Result<Zeroizing<[u8; GATEWAY_EXPORT_SIGNER_SEED_BYTES]>, ExportSignerSeedErrorV1> {
    CredentialDirectoryV1::open(directory, service_uid)
        .and_then(|credentials| {
            credentials.read(
                GATEWAY_EXPORT_SIGNER_CREDENTIAL_NAME,
                GATEWAY_EXPORT_SIGNER_SEED_BYTES,
            )
        })
        .map_err(ExportSignerSeedErrorV1::Credential)
        .and_then(|bytes| {
            <[u8; GATEWAY_EXPORT_SIGNER_SEED_BYTES]>::try_from(bytes.as_slice())
                .map(Zeroizing::new)
                .map_err(|_| ExportSignerSeedErrorV1::SeedLength)
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    /// A seed made for this run.
    fn seed() -> [u8; 33] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&ulid::Ulid::generate().to_bytes());
        let mut bytes = [0; 33];
        hasher.finalize_xof().fill(&mut bytes);
        bytes
    }

    fn chmod(path: &Path, mode: u32) -> TestResult {
        Ok(fs::set_permissions(path, fs::Permissions::from_mode(mode))?)
    }

    /// The seed read from a directory that holds `credentials`, each with mode `mode`.
    fn read(
        credentials: &[(&str, &[u8])],
        mode: u32,
    ) -> TestResult<Result<[u8; 32], ExportSignerSeedErrorV1>> {
        let directory = tempfile::tempdir()?;
        chmod(directory.path(), 0o700)?;
        for (name, bytes) in credentials {
            let path = directory.path().join(name);
            fs::write(&path, bytes)?;
            chmod(&path, mode)?;
        }
        let uid = rustix::process::geteuid().as_raw();
        Ok(read_export_signer_seed(directory.path(), uid).map(|seed| *seed))
    }

    #[test]
    fn the_seed_is_read_beside_other_credentials() -> TestResult {
        let seed = seed();
        let held = [
            ("another", seed.as_slice()),
            (GATEWAY_EXPORT_SIGNER_CREDENTIAL_NAME, &seed[..32]),
        ];
        assert_eq!(read(&held, 0o400)?.map(|read| read == seed[..32]), Ok(true));
        Ok(())
    }

    #[test]
    fn a_missing_unprotected_or_oversized_credential_is_refused() -> TestResult {
        let seed = seed();
        assert_eq!(
            read(&[], 0o400)?,
            Err(ExportSignerSeedErrorV1::Credential(
                CredentialErrorV1::Unavailable
            ))
        );
        let invalid = Err(ExportSignerSeedErrorV1::Credential(
            CredentialErrorV1::Invalid,
        ));
        let name = GATEWAY_EXPORT_SIGNER_CREDENTIAL_NAME;
        assert_eq!(read(&[(name, &seed[..32])], 0o600)?, invalid);
        assert_eq!(read(&[(name, &seed)], 0o400)?, invalid);
        Ok(())
    }

    #[test]
    fn a_short_credential_is_no_seed() -> TestResult {
        let seed = seed();
        let held = [(GATEWAY_EXPORT_SIGNER_CREDENTIAL_NAME, &seed[..31])];
        assert_eq!(
            read(&held, 0o400)?,
            Err(ExportSignerSeedErrorV1::SeedLength)
        );
        Ok(())
    }
}
