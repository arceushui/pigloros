//! The credential set of the command that records the Local Principal, which
//! grows while a host is set up: the Principal document always, and the
//! others once the command needs them. It holds no other name.

use pos_core::ErasureInventoryPersistencePortV1;
use pos_runtime::ErasureCoordinatorCompositionV1;
use pos_store::sqlite::SqliteStore;
use zeroize::Zeroizing;

use crate::credentials::{
    open_exact_credentials, CredentialDirectoryV1, CredentialErrorV1, ExactCredentialsV1,
};
use crate::{
    recovered_from, LocalErasureLoadErrorV1, LocalErasureTrustSourceV1,
    GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME, GATEWAY_REVOCATION_SIGNER_SEED_BYTES,
    KEYLESS_CREDENTIAL_NAMES, RESIDENT_KEYS_CREDENTIAL_NAME,
};

/// The checked credential directory of one run.
pub struct ProvisionCredentialsV1 {
    credentials: ExactCredentialsV1,
    source: LocalErasureTrustSourceV1,
    /// The Principal document.
    pub document: Zeroizing<Vec<u8>>,
    /// The seed of the Gateway's signing key, if the directory holds one.
    pub revocation_signer_seed: Option<Zeroizing<Vec<u8>>>,
}

impl ProvisionCredentialsV1 {
    /// Open the credential directory of `source` and read the document named
    /// `document` of at most `maximum` bytes, and the signer seed if it is
    /// there.
    ///
    /// # Errors
    /// Returns [`CredentialErrorV1::Unavailable`] without a directory or a
    /// document, and [`CredentialErrorV1::Invalid`] for another name in the
    /// directory or a failed custody check.
    pub fn open(
        source: &LocalErasureTrustSourceV1,
        (document, maximum): (&str, usize),
    ) -> Result<Self, CredentialErrorV1> {
        source
            .credential_directory
            .as_deref()
            .ok_or(CredentialErrorV1::Unavailable)
            .and_then(|directory| {
                let uid = rustix::process::geteuid().as_raw();
                CredentialDirectoryV1::open(directory, uid)
                    .and_then(|opened| opened.names())
                    .and_then(|names| {
                        let mut known = vec![
                            document,
                            GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME,
                            RESIDENT_KEYS_CREDENTIAL_NAME,
                        ];
                        known.extend(KEYLESS_CREDENTIAL_NAMES);
                        let found: Vec<&str> = names.iter().map(String::as_str).collect();
                        found
                            .iter()
                            .all(|name| known.contains(name))
                            .then_some(())
                            .ok_or(CredentialErrorV1::Invalid)
                            .and_then(|()| open_exact_credentials(directory, &found, uid))
                            .and_then(|credentials| {
                                Self::read(
                                    credentials,
                                    found.contains(&GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME),
                                    (document, maximum),
                                    source,
                                )
                            })
                    })
            })
    }

    fn read(
        credentials: ExactCredentialsV1,
        holds_signer: bool,
        (document, maximum): (&str, usize),
        source: &LocalErasureTrustSourceV1,
    ) -> Result<Self, CredentialErrorV1> {
        credentials.read(document, maximum).and_then(|document| {
            holds_signer
                .then(|| {
                    credentials.read(
                        GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME,
                        GATEWAY_REVOCATION_SIGNER_SEED_BYTES,
                    )
                })
                .transpose()
                .map(|revocation_signer_seed| Self {
                    credentials,
                    source: source.clone(),
                    document,
                    revocation_signer_seed,
                })
        })
    }

    /// The authority to open the store at `sqlite_path` under. A store with
    /// an erasure store identity is recovered with the trust credentials, and
    /// a store without one ignores them.
    ///
    /// # Errors
    /// Returns the [`LocalErasureLoadErrorV1`] of an unreadable store, or of
    /// a store with an identity whose trust credentials are missing or
    /// refused.
    pub fn composition(
        &self,
        sqlite_path: &str,
    ) -> Result<ErasureCoordinatorCompositionV1, LocalErasureLoadErrorV1> {
        SqliteStore::open(sqlite_path)
            .ok()
            .and_then(|mut store| {
                store
                    .erasure_store_identity()
                    .ok()
                    .map(|identity| (store, identity))
            })
            .ok_or(LocalErasureLoadErrorV1::StoreUnavailable)
            .and_then(|(mut store, identity)| {
                identity.map_or_else(
                    || Ok(ErasureCoordinatorCompositionV1::closed()),
                    |_| recovered_from(&mut store, &self.source, &self.credentials),
                )
            })
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::path::{Path, PathBuf};

    use pos_core::Hash;

    use super::*;
    use crate::deployment_trust::{DeploymentTrustErrorV1, RELEASE_TRUST_CREDENTIAL_NAME};
    use crate::signing_fixture::{credential_directory, Deployment, TestResult};
    use crate::{
        LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
    };

    const DOCUMENT: &str = "pigloros.local-principal";
    const PRINCIPAL: (&str, &[u8]) = (DOCUMENT, b"document");
    const SIGNER: (&str, &[u8]) = (GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME, &[7; 32]);
    const RESIDENT: (&str, &[u8]) = (RESIDENT_KEYS_CREDENTIAL_NAME, &[9; 32]);
    const ELB1: (&str, &[u8]) = (LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, b"elb1");
    const ELB1S: (&str, &[u8]) = (LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME, b"elb1s");
    const RELEASE: (&str, &[u8]) = (RELEASE_TRUST_CREDENTIAL_NAME, b"policy_id = 1");

    fn source(directory: Option<PathBuf>, parent: &Path) -> LocalErasureTrustSourceV1 {
        LocalErasureTrustSourceV1 {
            credential_directory: directory,
            trust_state: parent.join("absent-trust.db"),
        }
    }

    fn made(
        parent: &Path,
        name: &str,
        files: &[(&str, &[u8])],
    ) -> TestResult<LocalErasureTrustSourceV1> {
        let directory = credential_directory(&parent.join(name), files)?;
        Ok(source(Some(directory), parent))
    }

    fn opened(
        source: &LocalErasureTrustSourceV1,
    ) -> Result<ProvisionCredentialsV1, CredentialErrorV1> {
        ProvisionCredentialsV1::open(source, (DOCUMENT, PRINCIPAL.1.len()))
    }

    fn store_path(parent: &Path) -> String {
        parent.join("store.db").display().to_string()
    }

    #[test]
    fn the_document_is_read_alone_and_the_signer_seed_when_there() -> TestResult {
        let directory = tempfile::tempdir()?;
        let parent = directory.path();
        let alone = opened(&made(parent, "alone", &[PRINCIPAL])?)?;
        assert_eq!(alone.document.as_slice(), PRINCIPAL.1);
        assert!(alone.revocation_signer_seed.is_none());
        let all = [PRINCIPAL, SIGNER, RESIDENT, ELB1, ELB1S, RELEASE];
        let full = opened(&made(parent, "full", &all)?)?;
        assert_eq!(
            full.revocation_signer_seed
                .as_ref()
                .map(|seed| seed.to_vec()),
            Some(SIGNER.1.to_vec())
        );
        // A store without an identity ignores the trust credentials.
        assert!(full.composition(&store_path(parent)).is_ok());
        Ok(())
    }

    #[test]
    fn another_name_a_missing_document_and_an_over_long_credential_are_refused() -> TestResult {
        let directory = tempfile::tempdir()?;
        let parent = directory.path();
        let other: (&str, &[u8]) = ("pigloros.world-bodies", b"x");
        let long_document: (&str, &[u8]) = (DOCUMENT, b"documents");
        let long_signer: (&str, &[u8]) = (GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME, &[7; 33]);
        for (source, error) in [
            (
                made(parent, "extra", &[PRINCIPAL, other])?,
                CredentialErrorV1::Invalid,
            ),
            (
                made(parent, "signer-only", &[SIGNER])?,
                CredentialErrorV1::Unavailable,
            ),
            (
                made(parent, "long-document", &[long_document])?,
                CredentialErrorV1::Invalid,
            ),
            (
                made(parent, "long-signer", &[PRINCIPAL, long_signer])?,
                CredentialErrorV1::Invalid,
            ),
            (
                source(Some(parent.join("missing")), parent),
                CredentialErrorV1::Unavailable,
            ),
            (source(None, parent), CredentialErrorV1::Unavailable),
        ] {
            assert_eq!(opened(&source).err(), Some(error), "{source:?}");
        }
        Ok(())
    }

    #[test]
    fn a_store_with_an_identity_needs_all_three_trust_credentials() -> TestResult {
        let directory = tempfile::tempdir()?;
        let parent = directory.path();
        let deployment = Deployment::new(&[])?;
        let path = store_path(parent);
        SqliteStore::open(&path)?.init_erasure_store_identity(Hash::from_bytes([0x5a; 32]))?;
        for (name, files) in [
            ("no-bundle", [PRINCIPAL, ELB1S, RELEASE]),
            ("no-signature", [PRINCIPAL, ELB1, RELEASE]),
            ("no-release", [PRINCIPAL, ELB1, ELB1S]),
        ] {
            let credentials = opened(&made(parent, name, &files)?)?;
            assert_eq!(
                credentials.composition(&path).err(),
                Some(LocalErasureLoadErrorV1::Credentials),
                "{name}"
            );
        }
        // All three are read: the release anchor is decoded.
        let credentials = opened(&made(parent, "full", &[PRINCIPAL, ELB1, ELB1S, RELEASE])?)?;
        assert_eq!(
            credentials.composition(&path).err(),
            Some(LocalErasureLoadErrorV1::Trust(
                DeploymentTrustErrorV1::ReleaseTrustInvalid
            ))
        );
        let release = (RELEASE_TRUST_CREDENTIAL_NAME, deployment.release.as_bytes());
        let trusted = opened(&made(
            parent,
            "trusted",
            &[PRINCIPAL, ELB1, ELB1S, release],
        )?)?;
        assert!(trusted.composition(&path).is_err());
        Ok(())
    }

    #[test]
    fn an_unreadable_store_is_unavailable() -> TestResult {
        let directory = tempfile::tempdir()?;
        let parent = directory.path();
        let credentials = opened(&made(parent, "alone", &[PRINCIPAL])?)?;
        let absent = parent.join("absent").join("store.db").display().to_string();
        let path = store_path(parent);
        drop(SqliteStore::open(&path)?);
        rusqlite::Connection::open(&path)?.execute("DROP TABLE erasure_store_identity", [])?;
        assert_eq!(
            credentials.composition(&absent).err(),
            Some(LocalErasureLoadErrorV1::StoreUnavailable)
        );
        Ok(())
    }
}
