#![forbid(unsafe_code)]
#![cfg_attr(all(coverage_nightly, test), feature(coverage_attribute))]

// What ships is a release build, so no release build may carry the test-only
// credential custody.
#[cfg(all(feature = "hand-built-credentials", not(debug_assertions)))]
compile_error!("hand-built-credentials is for tests and needs debug assertions");

use std::path::PathBuf;

use pos_core::{
    AuthorityPersistencePortV1, CoreError, ErasureHostErrorV1, ErasureInventoryPersistencePortV1,
    ErasurePersistencePortV1, ErasureRecoveryLimitsV1, EventStore, StoreVersionRefusalV1,
};
#[cfg(target_os = "linux")]
use pos_runtime::LocalErasureCompositionErrorV1;
use pos_runtime::{ErasureCoordinatorCompositionV1, ErasureExecutionHostV1};
use pos_store::{sqlite::SqliteStore, StoreConfig};
#[cfg(target_os = "linux")]
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
pub mod composition;
#[cfg(target_os = "linux")]
pub mod credentials;
pub mod deployment_trust;
pub mod local_principal;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod revocation_signer;

pub const LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME: &str = "pigloros.local-erasure-bundle";

pub const LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME: &str =
    "pigloros.local-erasure-bundle-signature";

pub const MAX_LOCAL_ERASURE_BUNDLE_CREDENTIAL_BYTES: usize = 65_536;

pub const WORLD_BODIES_CREDENTIAL_NAME: &str = "pigloros.world-bodies";

pub const MAX_WORLD_BODIES_CREDENTIAL_BYTES: usize = 16 * 1_024;

pub const KEYLESS_CREDENTIAL_NAMES: [&str; 3] = [
    LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME,
    LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
    deployment_trust::RELEASE_TRUST_CREDENTIAL_NAME,
];

pub const CREDENTIALS_DIRECTORY_VARIABLE: &str = "CREDENTIALS_DIRECTORY";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalErasureLoadErrorV1 {
    StoreUnavailable,
    StoreVersion(StoreVersionRefusalV1),
    CredentialsMissing,
    Credentials,
    #[cfg(target_os = "linux")]
    Trust(deployment_trust::DeploymentTrustErrorV1),
    Principal(local_principal::LocalPrincipalReadErrorV1),
    PrincipalMissing,
    #[cfg(target_os = "linux")]
    Composition(LocalErasureCompositionErrorV1),
    #[cfg(not(target_os = "linux"))]
    PlatformUnsupported,
}

impl std::fmt::Display for LocalErasureLoadErrorV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StoreUnavailable => formatter.write_str("the local erasure store cannot be read"),
            Self::StoreVersion(refusal) => std::fmt::Display::fmt(refusal, formatter),
            Self::CredentialsMissing => formatter.write_str(
                "the store records an erasure store identity but no credential directory is set",
            ),
            Self::Credentials => {
                formatter.write_str("the local erasure credentials are unavailable or invalid")
            }
            #[cfg(target_os = "linux")]
            Self::Trust(error) => std::fmt::Display::fmt(error, formatter),
            Self::Principal(error) => std::fmt::Display::fmt(error, formatter),
            Self::PrincipalMissing => formatter.write_str(
                "the store records no Local Principal; run provision-local-principal first",
            ),
            #[cfg(target_os = "linux")]
            Self::Composition(error) => std::fmt::Display::fmt(error, formatter),
            #[cfg(not(target_os = "linux"))]
            Self::PlatformUnsupported => {
                formatter.write_str("local erasure requires Linux systemd credentials")
            }
        }
    }
}

impl std::error::Error for LocalErasureLoadErrorV1 {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalErasureOpenErrorV1 {
    Load(LocalErasureLoadErrorV1),
    Host(ErasureHostErrorV1),
}

impl std::fmt::Display for LocalErasureOpenErrorV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Load(error) => std::fmt::Display::fmt(error, formatter),
            Self::Host(error) => std::fmt::Display::fmt(error, formatter),
        }
    }
}

impl std::error::Error for LocalErasureOpenErrorV1 {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalErasureTrustSourceV1 {
    pub credential_directory: Option<PathBuf>,
    pub trust_state: PathBuf,
}

impl LocalErasureTrustSourceV1 {
    #[must_use]
    pub fn deployment(credential_directory: Option<PathBuf>) -> Self {
        Self {
            credential_directory,
            trust_state: PathBuf::from(deployment_trust::DEPLOYMENT_TRUST_STATE_PATH),
        }
    }

    #[must_use]
    pub fn from_environment() -> Self {
        Self::deployment(std::env::var_os(CREDENTIALS_DIRECTORY_VARIABLE).map(PathBuf::from))
    }
}

pub struct LocalErasureRecoveryV1;

impl LocalErasureRecoveryV1 {
    /// # Errors
    /// Returns the [`LocalErasureLoadErrorV1`] that refuses a store with an
    /// erasure store identity; it never falls back to the closed
    /// composition.
    pub fn for_store<S>(
        store: &mut S,
        source: &LocalErasureTrustSourceV1,
    ) -> Result<ErasureCoordinatorCompositionV1, LocalErasureLoadErrorV1>
    where
        S: ErasureInventoryPersistencePortV1
            + ErasurePersistencePortV1
            + EventStore
            + AuthorityPersistencePortV1
            + ?Sized,
    {
        store
            .erasure_store_identity()
            .ok()
            .ok_or(LocalErasureLoadErrorV1::StoreUnavailable)
            .and_then(|identity| {
                identity.map_or_else(
                    || Ok(ErasureCoordinatorCompositionV1::closed()),
                    |_| recovered(store, source),
                )
            })
    }

    /// # Errors
    /// Returns [`LocalErasureLoadErrorV1::StoreUnavailable`] when the file
    /// cannot be opened, else the [`Self::for_store`] refusals.
    pub fn for_config(
        config: &StoreConfig,
        source: &LocalErasureTrustSourceV1,
    ) -> Result<ErasureCoordinatorCompositionV1, LocalErasureLoadErrorV1> {
        match config {
            StoreConfig::Sqlite { path } => SqliteStore::open(path)
                .map_err(open_refusal)
                .and_then(|mut store| Self::for_store(&mut store, source)),
            StoreConfig::Memory | StoreConfig::SqliteInMemory => {
                Ok(ErasureCoordinatorCompositionV1::closed())
            }
        }
    }

    /// # Errors
    /// Returns [`LocalErasureLoadErrorV1::StoreUnavailable`] when the file
    /// cannot be opened, else the [`Self::for_store`] refusals.
    pub fn for_read_only(
        path: &str,
        source: &LocalErasureTrustSourceV1,
    ) -> Result<ErasureCoordinatorCompositionV1, LocalErasureLoadErrorV1> {
        SqliteStore::open_read_only(path)
            .map_err(open_refusal)
            .and_then(|mut store| Self::for_store(&mut store, source))
    }

    /// # Errors
    /// Returns [`LocalErasureOpenErrorV1::Load`] for a refused composition
    /// and [`LocalErasureOpenErrorV1::Host`] when the host refuses the
    /// store.
    pub fn open_host(
        config: StoreConfig,
        source: &LocalErasureTrustSourceV1,
    ) -> Result<ErasureExecutionHostV1, LocalErasureOpenErrorV1> {
        Self::for_config(&config, source)
            .map_err(LocalErasureOpenErrorV1::Load)
            .and_then(|composition| {
                ErasureExecutionHostV1::open_with_authority(
                    config,
                    &composition,
                    ErasureRecoveryLimitsV1::compiled_maximum(),
                )
                .map_err(LocalErasureOpenErrorV1::Host)
            })
    }

    /// # Errors
    /// Returns [`LocalErasureOpenErrorV1::Load`] for a missing or mismatched
    /// credential set, an unreadable credential or a refused composition, and
    /// [`LocalErasureOpenErrorV1::Host`] when the host refuses the store.
    #[cfg(target_os = "linux")]
    pub fn open_host_with_credential(
        config: StoreConfig,
        source: &LocalErasureTrustSourceV1,
        name: &str,
        maximum: usize,
    ) -> Result<(ErasureExecutionHostV1, Zeroizing<Vec<u8>>), LocalErasureOpenErrorV1> {
        credentialed_composition(&config, source, (name, maximum))
            .map_err(LocalErasureOpenErrorV1::Load)
            .and_then(|(composition, credential)| {
                ErasureExecutionHostV1::open_with_authority(
                    config,
                    &composition,
                    ErasureRecoveryLimitsV1::compiled_maximum(),
                )
                .map(|host| (host, credential))
                .map_err(LocalErasureOpenErrorV1::Host)
            })
    }

    /// # Errors
    /// Returns the [`Self::open_host`] refusals.
    pub fn open_read_only_host(
        path: &str,
        source: &LocalErasureTrustSourceV1,
    ) -> Result<ErasureExecutionHostV1, LocalErasureOpenErrorV1> {
        Self::for_read_only(path, source)
            .map_err(LocalErasureOpenErrorV1::Load)
            .and_then(|composition| {
                ErasureExecutionHostV1::open_read_only_with_authority(
                    path,
                    &composition,
                    ErasureRecoveryLimitsV1::compiled_maximum(),
                )
                .map_err(LocalErasureOpenErrorV1::Host)
            })
    }
}

/// A failed store open: a version refusal keeps its message.
fn open_refusal(error: CoreError) -> LocalErasureLoadErrorV1 {
    error.into_store_version().map_or(
        LocalErasureLoadErrorV1::StoreUnavailable,
        LocalErasureLoadErrorV1::StoreVersion,
    )
}

#[cfg(target_os = "linux")]
fn recovered<S>(
    store: &mut S,
    source: &LocalErasureTrustSourceV1,
) -> Result<ErasureCoordinatorCompositionV1, LocalErasureLoadErrorV1>
where
    S: ErasureInventoryPersistencePortV1
        + ErasurePersistencePortV1
        + EventStore
        + AuthorityPersistencePortV1
        + ?Sized,
{
    open_exact_set(source, &KEYLESS_CREDENTIAL_NAMES)
        .and_then(|credentials| recovered_from(store, source, &credentials))
}

#[cfg(not(target_os = "linux"))]
const fn recovered<S>(
    store: &mut S,
    source: &LocalErasureTrustSourceV1,
) -> Result<ErasureCoordinatorCompositionV1, LocalErasureLoadErrorV1>
where
    S: ErasureInventoryPersistencePortV1
        + ErasurePersistencePortV1
        + EventStore
        + AuthorityPersistencePortV1
        + ?Sized,
{
    let _ = (store, source);
    Err(LocalErasureLoadErrorV1::PlatformUnsupported)
}

#[cfg(target_os = "linux")]
fn open_exact_set(
    source: &LocalErasureTrustSourceV1,
    names: &[&str],
) -> Result<credentials::ExactCredentialsV1, LocalErasureLoadErrorV1> {
    source
        .credential_directory
        .as_deref()
        .ok_or(LocalErasureLoadErrorV1::CredentialsMissing)
        .and_then(|directory| {
            credentials::open_exact_credentials(
                directory,
                names,
                rustix::process::geteuid().as_raw(),
            )
            .ok()
            .ok_or(LocalErasureLoadErrorV1::Credentials)
        })
}

#[cfg(target_os = "linux")]
fn recovered_from<S>(
    store: &mut S,
    source: &LocalErasureTrustSourceV1,
    credentials: &credentials::ExactCredentialsV1,
) -> Result<ErasureCoordinatorCompositionV1, LocalErasureLoadErrorV1>
where
    S: ErasureInventoryPersistencePortV1
        + ErasurePersistencePortV1
        + EventStore
        + AuthorityPersistencePortV1
        + ?Sized,
{
    composition::LocalErasureTrustCredentialsV1::read(credentials).and_then(|trust| {
        composition::compose_local_erasure(
            store,
            &composition::LocalErasureLoadInputsV1 {
                bundle: &trust.bundle,
                bundle_signature: &trust.bundle_signature,
                trust_state: &source.trust_state,
                execution_binding: None,
            },
            trust.release,
        )
    })
}

#[cfg(target_os = "linux")]
fn credential_names(name: &str, identified: bool) -> Vec<&str> {
    let mut names = vec![name];
    if identified {
        names.extend(KEYLESS_CREDENTIAL_NAMES);
    }
    names.sort_unstable();
    names
}

#[cfg(target_os = "linux")]
fn read_credential(
    credentials: &credentials::ExactCredentialsV1,
    (name, maximum): (&str, usize),
) -> Result<Zeroizing<Vec<u8>>, LocalErasureLoadErrorV1> {
    credentials
        .read(name, maximum)
        .ok()
        .ok_or(LocalErasureLoadErrorV1::Credentials)
}

#[cfg(target_os = "linux")]
fn credentialed_composition(
    config: &StoreConfig,
    source: &LocalErasureTrustSourceV1,
    credential: (&str, usize),
) -> Result<(ErasureCoordinatorCompositionV1, Zeroizing<Vec<u8>>), LocalErasureLoadErrorV1> {
    match config {
        StoreConfig::Sqlite { path } => SqliteStore::open(path)
            .map_err(open_refusal)
            .and_then(|mut store| store_with_credential(&mut store, source, credential)),
        StoreConfig::Memory | StoreConfig::SqliteInMemory => {
            Err(LocalErasureLoadErrorV1::StoreUnavailable)
        }
    }
}

#[cfg(target_os = "linux")]
fn store_with_credential<S>(
    store: &mut S,
    source: &LocalErasureTrustSourceV1,
    credential: (&str, usize),
) -> Result<(ErasureCoordinatorCompositionV1, Zeroizing<Vec<u8>>), LocalErasureLoadErrorV1>
where
    S: ErasureInventoryPersistencePortV1
        + ErasurePersistencePortV1
        + EventStore
        + AuthorityPersistencePortV1
        + ?Sized,
{
    store
        .erasure_store_identity()
        .ok()
        .ok_or(LocalErasureLoadErrorV1::StoreUnavailable)
        .and_then(|identity| {
            let identified = identity.is_some();
            open_exact_set(source, &credential_names(credential.0, identified)).and_then(
                |credentials| {
                    read_credential(&credentials, credential).and_then(|bytes| {
                        store_authority(store, source, (&credentials, identified))
                            .map(|composition| (composition, bytes))
                    })
                },
            )
        })
}

#[cfg(target_os = "linux")]
fn store_authority<S>(
    store: &mut S,
    source: &LocalErasureTrustSourceV1,
    (credentials, identified): (&credentials::ExactCredentialsV1, bool),
) -> Result<ErasureCoordinatorCompositionV1, LocalErasureLoadErrorV1>
where
    S: ErasureInventoryPersistencePortV1
        + ErasurePersistencePortV1
        + EventStore
        + AuthorityPersistencePortV1
        + ?Sized,
{
    if identified {
        recovered_from(store, source, credentials)
    } else {
        Ok(ErasureCoordinatorCompositionV1::closed())
    }
}

#[must_use]
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(u64::MAX, |elapsed| elapsed.as_secs())
}

#[cfg(target_os = "linux")]
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "../tests/support/signing.rs"]
pub mod signing_fixture;

#[cfg(target_os = "linux")]
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::path::Path;

    use pos_core::Hash;
    use pos_store::trust_policy_registry::TrustPolicyRegistryErrorV1;

    use super::deployment_trust::{
        DeploymentTrustErrorV1, DEPLOYMENT_TRUST_STATE_PATH, RELEASE_TRUST_CREDENTIAL_NAME,
    };
    use super::signing_fixture::{credential_directory, Deployment, TestResult};
    use super::*;

    fn store_path(directory: &Path) -> TestResult<String> {
        Ok(directory
            .join("store.db")
            .to_str()
            .ok_or("temporary path is not UTF-8")?
            .to_owned())
    }

    fn identified(path: &str) -> TestResult<SqliteStore> {
        let mut store = SqliteStore::open(path)?;
        store.init_erasure_store_identity(Hash::from_bytes([0x5a; 32]))?;
        Ok(store)
    }

    fn source(directory: Option<&Path>, trust_state: &Path) -> LocalErasureTrustSourceV1 {
        LocalErasureTrustSourceV1 {
            credential_directory: directory.map(Path::to_path_buf),
            trust_state: trust_state.to_path_buf(),
        }
    }

    fn refused(
        store: &mut SqliteStore,
        source: &LocalErasureTrustSourceV1,
    ) -> Option<LocalErasureLoadErrorV1> {
        LocalErasureRecoveryV1::for_store(store, source).err()
    }

    #[test]
    fn a_store_without_an_identity_composes_the_closed_authority() -> TestResult {
        let directory = tempfile::tempdir()?;
        let none = source(None, &directory.path().join("absent-trust.db"));
        for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
            assert!(LocalErasureRecoveryV1::for_config(&config, &none).is_ok());
        }
        let path = store_path(directory.path())?;
        let config = StoreConfig::Sqlite { path: path.clone() };
        assert!(LocalErasureRecoveryV1::for_config(&config, &none).is_ok());
        assert!(LocalErasureRecoveryV1::for_read_only(&path, &none).is_ok());
        Ok(())
    }

    #[test]
    fn a_store_without_an_identity_opens_under_the_closed_authority() -> TestResult {
        let directory = tempfile::tempdir()?;
        let none = source(None, &directory.path().join("absent-trust.db"));
        assert!(LocalErasureRecoveryV1::open_host(StoreConfig::Memory, &none).is_ok());
        let path = store_path(directory.path())?;
        let config = StoreConfig::Sqlite { path: path.clone() };
        assert!(LocalErasureRecoveryV1::open_host(config, &none).is_ok());
        assert!(LocalErasureRecoveryV1::open_read_only_host(&path, &none).is_ok());
        drop(identified(&path)?);
        let config = StoreConfig::Sqlite { path: path.clone() };
        for refusal in [
            LocalErasureRecoveryV1::open_host(config, &none).err(),
            LocalErasureRecoveryV1::open_read_only_host(&path, &none).err(),
        ] {
            assert_eq!(
                refusal,
                Some(LocalErasureOpenErrorV1::Load(
                    LocalErasureLoadErrorV1::CredentialsMissing
                ))
            );
        }
        for (error, message) in [
            (
                LocalErasureOpenErrorV1::Load(LocalErasureLoadErrorV1::StoreUnavailable),
                LocalErasureLoadErrorV1::StoreUnavailable.to_string(),
            ),
            (
                LocalErasureOpenErrorV1::Host(ErasureHostErrorV1::RecoveryUnavailable),
                ErasureHostErrorV1::RecoveryUnavailable.to_string(),
            ),
        ] {
            assert_eq!(error.to_string(), message);
        }
        Ok(())
    }

    #[test]
    fn an_unreadable_store_is_unavailable() -> TestResult {
        let directory = tempfile::tempdir()?;
        let none = source(None, &directory.path().join("absent-trust.db"));
        let absent = directory.path().join("absent").join("store.db");
        let absent = absent.to_str().ok_or("temporary path is not UTF-8")?;
        let config = StoreConfig::Sqlite {
            path: absent.to_owned(),
        };
        for refusal in [
            LocalErasureRecoveryV1::for_config(&config, &none).err(),
            LocalErasureRecoveryV1::for_read_only(absent, &none).err(),
        ] {
            assert_eq!(refusal, Some(LocalErasureLoadErrorV1::StoreUnavailable));
        }
        let path = store_path(directory.path())?;
        let mut store = identified(&path)?;
        rusqlite::Connection::open(&path)?.execute("DROP TABLE erasure_store_identity", [])?;
        assert_eq!(
            refused(&mut store, &none),
            Some(LocalErasureLoadErrorV1::StoreUnavailable)
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_store_of_another_version_keeps_its_refusal() -> TestResult {
        let directory = tempfile::tempdir()?;
        let none = source(None, &directory.path().join("absent-trust.db"));
        let path = store_path(directory.path())?;
        drop(SqliteStore::open(&path)?);
        rusqlite::Connection::open(&path)?.execute_batch("PRAGMA user_version = 2")?;
        let config = StoreConfig::Sqlite { path: path.clone() };
        let newer =
            LocalErasureLoadErrorV1::StoreVersion(StoreVersionRefusalV1::Newer { found: 2 });
        for refusal in [
            LocalErasureRecoveryV1::for_config(&config, &none).err(),
            LocalErasureRecoveryV1::for_read_only(&path, &none).err(),
        ] {
            assert_eq!(refusal, Some(newer));
        }
        assert_eq!(
            LocalErasureRecoveryV1::open_host_with_credential(config, &none, "any", 1).err(),
            Some(LocalErasureOpenErrorV1::Load(newer))
        );
        assert_eq!(
            newer.to_string(),
            "the database is newer than this program: its store version is 2"
        );
        Ok(())
    }

    #[test]
    fn an_identified_store_without_its_credentials_fails_closed() -> TestResult {
        let directory = tempfile::tempdir()?;
        let trust_state = directory.path().join("absent-trust.db");
        let mut store = identified(&store_path(directory.path())?)?;
        assert_eq!(
            refused(&mut store, &source(None, &trust_state)),
            Some(LocalErasureLoadErrorV1::CredentialsMissing)
        );
        let partial = credential_directory(
            &directory.path().join("partial"),
            &[(LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, b"elb1".as_slice())],
        )?;
        for credentials in [directory.path().join("missing"), partial] {
            assert_eq!(
                refused(&mut store, &source(Some(&credentials), &trust_state)),
                Some(LocalErasureLoadErrorV1::Credentials)
            );
        }
        Ok(())
    }

    #[test]
    fn each_trust_input_of_an_identified_store_is_a_typed_refusal() -> TestResult {
        let directory = tempfile::tempdir()?;
        let deployment = Deployment::new(&[])?;
        let mut store = identified(&store_path(directory.path())?)?;
        let at_bound = vec![0x5a; MAX_LOCAL_ERASURE_BUNDLE_CREDENTIAL_BYTES];
        let over_bound = vec![0x5a; MAX_LOCAL_ERASURE_BUNDLE_CREDENTIAL_BYTES + 1];
        let cases: [(&str, &[u8], &[u8], LocalErasureLoadErrorV1); 3] = [
            (
                "over-bound",
                &over_bound,
                deployment.release.as_bytes(),
                LocalErasureLoadErrorV1::Credentials,
            ),
            (
                "release",
                &at_bound,
                b"policy_id = 1",
                LocalErasureLoadErrorV1::Trust(DeploymentTrustErrorV1::ReleaseTrustInvalid),
            ),
            (
                "unprovisioned",
                &at_bound,
                deployment.release.as_bytes(),
                LocalErasureLoadErrorV1::PrincipalMissing,
            ),
        ];
        for (name, bundle, release, error) in cases {
            let credentials = credential_directory(
                &directory.path().join(name),
                &[
                    (LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, bundle),
                    (
                        LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
                        b"elb1s".as_slice(),
                    ),
                    (RELEASE_TRUST_CREDENTIAL_NAME, release),
                ],
            )?;
            assert_eq!(
                refused(&mut store, &source(Some(&credentials), &deployment.state)),
                Some(error),
                "{name}"
            );
        }
        let credentials = directory.path().join("unprovisioned");
        assert_eq!(
            refused(
                &mut store,
                &source(
                    Some(&credentials),
                    &directory.path().join("absent-trust.db")
                )
            ),
            Some(LocalErasureLoadErrorV1::Trust(
                DeploymentTrustErrorV1::TrustState(TrustPolicyRegistryErrorV1::MissingState)
            ))
        );
        Ok(())
    }

    const CREDENTIAL: &[u8] = b"schema_version = 1";
    const OVER_BOUND: &[u8] = b"schema_version = 12";
    const ELB1: (&str, &[u8]) = (LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, b"elb1");
    const ELB1S: (&str, &[u8]) = (LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME, b"elb1s");
    const BODIES: (&str, &[u8]) = (WORLD_BODIES_CREDENTIAL_NAME, CREDENTIAL);

    fn must<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
    }

    fn made(parent: &Path, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
        must(credential_directory(&parent.join(name), files))
    }

    fn sqlite(parent: &Path) -> StoreConfig {
        StoreConfig::Sqlite {
            path: parent.join("store.db").display().to_string(),
        }
    }

    fn world_bodies(
        config: StoreConfig,
        source: &LocalErasureTrustSourceV1,
    ) -> Result<Vec<u8>, LocalErasureOpenErrorV1> {
        LocalErasureRecoveryV1::open_host_with_credential(
            config,
            source,
            WORLD_BODIES_CREDENTIAL_NAME,
            CREDENTIAL.len(),
        )
        .map(|(_host, bytes)| bytes.to_vec())
    }

    fn refusal(
        config: StoreConfig,
        directory: Option<&Path>,
        trust_state: &Path,
    ) -> Option<LocalErasureLoadErrorV1> {
        match world_bodies(config, &source(directory, trust_state)) {
            Err(LocalErasureOpenErrorV1::Load(error)) => Some(error),
            _ => None,
        }
    }

    #[test]
    fn the_credential_names_are_pinned() {
        assert_eq!(WORLD_BODIES_CREDENTIAL_NAME, "pigloros.world-bodies");
        assert_eq!(MAX_WORLD_BODIES_CREDENTIAL_BYTES, 16_384);
        assert_eq!(
            credential_names(WORLD_BODIES_CREDENTIAL_NAME, false),
            [WORLD_BODIES_CREDENTIAL_NAME]
        );
        assert_eq!(
            credential_names(WORLD_BODIES_CREDENTIAL_NAME, true),
            [
                LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME,
                LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
                RELEASE_TRUST_CREDENTIAL_NAME,
                WORLD_BODIES_CREDENTIAL_NAME,
            ]
        );
    }

    #[test]
    fn a_store_without_an_identity_opens_with_exactly_its_credential() {
        let directory = must(tempfile::tempdir());
        let trust_state = directory.path().join("absent-trust.db");
        let exact = made(directory.path(), "exact", &[BODIES]);
        let from = source(Some(&exact), &trust_state);
        assert_eq!(
            must(world_bodies(sqlite(directory.path()), &from)),
            CREDENTIAL
        );
    }

    #[test]
    fn a_store_without_an_identity_refuses_any_other_credential_set() {
        let directory = must(tempfile::tempdir());
        let parent = directory.path();
        let trust_state = parent.join("absent-trust.db");
        let release: (&str, &[u8]) = (RELEASE_TRUST_CREDENTIAL_NAME, b"x");
        let cases = [
            made(parent, "extra", &[BODIES, release]),
            made(parent, "other", &[release]),
            made(
                parent,
                "over",
                &[(WORLD_BODIES_CREDENTIAL_NAME, OVER_BOUND)],
            ),
        ];
        for credentials in cases {
            assert_eq!(
                refusal(sqlite(parent), Some(&credentials), &trust_state),
                Some(LocalErasureLoadErrorV1::Credentials),
                "{credentials:?}"
            );
        }
    }

    #[test]
    fn an_in_memory_store_is_refused_with_or_without_credentials() {
        let directory = must(tempfile::tempdir());
        let parent = directory.path();
        let trust_state = parent.join("absent-trust.db");
        let exact = made(parent, "exact", &[BODIES]);
        for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
            for credentials in [None, Some(exact.as_path())] {
                assert_eq!(
                    refusal(config.clone(), credentials, &trust_state),
                    Some(LocalErasureLoadErrorV1::StoreUnavailable)
                );
            }
        }
    }

    #[test]
    fn a_missing_directory_or_store_is_refused() {
        let directory = must(tempfile::tempdir());
        let parent = directory.path();
        let trust_state = parent.join("absent-trust.db");
        assert_eq!(
            refusal(sqlite(parent), None, &trust_state),
            Some(LocalErasureLoadErrorV1::CredentialsMissing)
        );
        let absent = StoreConfig::Sqlite {
            path: parent.join("absent").join("store.db").display().to_string(),
        };
        let exact = made(parent, "exact", &[BODIES]);
        assert_eq!(
            refusal(absent, Some(&exact), &trust_state),
            Some(LocalErasureLoadErrorV1::StoreUnavailable)
        );
    }

    #[test]
    fn an_identified_store_refuses_a_set_without_the_trust_credentials() {
        let directory = must(tempfile::tempdir());
        let parent = directory.path();
        let deployment = must(Deployment::new(&[]));
        drop(must(identified(&store_path(parent).unwrap_or_default())));
        let release: (&str, &[u8]) = (RELEASE_TRUST_CREDENTIAL_NAME, deployment.release.as_bytes());
        let cases = [
            made(parent, "only", &[BODIES]),
            made(parent, "trust-only", &[ELB1, ELB1S, release]),
        ];
        for credentials in cases {
            assert_eq!(
                refusal(sqlite(parent), Some(&credentials), &deployment.state),
                Some(LocalErasureLoadErrorV1::Credentials),
                "{credentials:?}"
            );
        }
    }

    #[test]
    fn an_identified_store_with_every_credential_reaches_the_principal() {
        let directory = must(tempfile::tempdir());
        let parent = directory.path();
        let deployment = must(Deployment::new(&[]));
        drop(must(identified(&store_path(parent).unwrap_or_default())));
        let release: (&str, &[u8]) = (RELEASE_TRUST_CREDENTIAL_NAME, deployment.release.as_bytes());
        let full = made(parent, "full", &[BODIES, ELB1, ELB1S, release]);
        let over = made(
            parent,
            "over",
            &[
                (WORLD_BODIES_CREDENTIAL_NAME, OVER_BOUND),
                ELB1,
                ELB1S,
                release,
            ],
        );
        for (credentials, expected) in [
            (full, LocalErasureLoadErrorV1::PrincipalMissing),
            (over, LocalErasureLoadErrorV1::Credentials),
        ] {
            assert_eq!(
                refusal(sqlite(parent), Some(&credentials), &deployment.state),
                Some(expected)
            );
        }
    }

    #[test]
    fn the_deployment_source_reads_the_fixed_trust_state_store() {
        let deployment = LocalErasureTrustSourceV1::deployment(None);
        assert_eq!(
            deployment.trust_state,
            Path::new(DEPLOYMENT_TRUST_STATE_PATH)
        );
        assert_eq!(deployment.credential_directory, None);
        let environment = LocalErasureTrustSourceV1::from_environment();
        assert_eq!(
            environment.credential_directory,
            std::env::var_os(CREDENTIALS_DIRECTORY_VARIABLE).map(PathBuf::from)
        );
        assert_eq!(environment.trust_state, deployment.trust_state);
    }

    #[test]
    fn the_unix_clock_reads_the_present() {
        let now = unix_now();
        assert!(now > 1_700_000_000 && now < 4_000_000_000, "{now}");
    }

    #[test]
    fn each_refusal_reads_as_its_payload_free_message() {
        let corrupt = local_principal::LocalPrincipalReadErrorV1::Corrupt;
        for (error, message) in [
            (
                LocalErasureLoadErrorV1::StoreUnavailable,
                "the local erasure store cannot be read".to_owned(),
            ),
            (
                LocalErasureLoadErrorV1::CredentialsMissing,
                "the store records an erasure store identity but no credential directory is set"
                    .to_owned(),
            ),
            (
                LocalErasureLoadErrorV1::Credentials,
                "the local erasure credentials are unavailable or invalid".to_owned(),
            ),
            (
                LocalErasureLoadErrorV1::Trust(DeploymentTrustErrorV1::ReleaseTrustInvalid),
                "the release trust credential is invalid".to_owned(),
            ),
            (
                LocalErasureLoadErrorV1::Principal(corrupt),
                corrupt.to_string(),
            ),
            (
                LocalErasureLoadErrorV1::PrincipalMissing,
                "the store records no Local Principal; run provision-local-principal first"
                    .to_owned(),
            ),
            (
                LocalErasureLoadErrorV1::Composition(LocalErasureCompositionErrorV1::BundleInvalid),
                "local erasure bundle is invalid".to_owned(),
            ),
        ] {
            assert_eq!(error.to_string(), message);
        }
    }
}
