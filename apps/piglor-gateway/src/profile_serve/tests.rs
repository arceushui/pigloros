#![cfg(test)]
use super::*;
use crate::{
    local_principal::{provision_local_principal, LocalPrincipalProvisionV1},
    mode_profile::bind_test_store,
    GatewayOperationV1,
};
use pos_core::{EntityId, KeyRegistrationV1, KeyRegistryStateV1, PrincipalRefV1};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_store::{
    owner_store_binding::release_claimed_identity_for_test,
    owner_store_composition::{reclaim_retained_connections_for_test, release_retired_roots_in},
    owner_store_installation::install_owner_store_namespace_v1,
    sqlite::SqliteStore,
};
use std::{
    collections::BTreeSet,
    fs,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const MAIN: &str = "store.db";
const SEED: u8 = 7;

struct Options {
    bound: Option<GatewayModeProfileIdV1>,
    principal: bool,
    registered: Option<(u64, u8)>,
    credential: Option<u8>,
}

impl Options {
    const fn complete() -> Self {
        Self {
            bound: Some(GatewayModeProfileIdV1::Local),
            principal: true,
            registered: Some((1, SEED)),
            credential: Some(SEED),
        }
    }
}

struct Release(PathBuf);

impl Release {
    fn run(&self) {
        reclaim_retained_connections_for_test();
        release_retired_roots_in(&self.0);
        if let Ok(metadata) = fs::metadata(self.0.join(MAIN)) {
            release_claimed_identity_for_test([metadata.dev(), metadata.ino()]);
        }
    }
}

impl Drop for Release {
    fn drop(&mut self) {
        self.run();
    }
}

struct Fixture {
    release: Release,
    directory: tempfile::TempDir,
    credentials: tempfile::TempDir,
    path: String,
}

fn private_directory() -> TestResult<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?)
}

fn register(store: &mut SqliteStore, (epoch, label): (u64, u8)) -> TestResult {
    let key = SigningKeyMaterial::from_seed(&[label; 32]);
    let mut registry = store
        .load_key_registry()?
        .unwrap_or_else(KeyRegistryStateV1::new);
    registry.register_key(KeyRegistrationV1::new(
        gateway_revocation_signer_identity_v1(epoch),
        key.material_digest(),
        Some(key.public_verification_key()),
    ))?;
    store.save_key_registry(&registry)?;
    Ok(())
}

fn write_credential(directory: &tempfile::TempDir, label: u8) -> TestResult {
    let file = directory
        .path()
        .join(GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME);
    fs::write(&file, [label; 32])?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400))?;
    Ok(())
}

fn fixture(options: &Options) -> TestResult<Fixture> {
    let directory = private_directory()?;
    let path = directory.path().join(MAIN).to_string_lossy().into_owned();
    let mut store = SqliteStore::open(&path)?;
    if let Some(profile) = options.bound {
        bind_test_store(&mut store, profile)?;
    }
    if options.principal {
        provision_local_principal(
            &mut store,
            &LocalPrincipalProvisionV1::try_new(
                &PrincipalRefV1::try_new([9; 16], "local")?,
                [EntityId::new()],
                [GatewayOperationV1::CREATE_TIMELINE],
            )?,
        )?;
    }
    if let Some(registered) = options.registered {
        register(&mut store, registered)?;
    }
    drop(store);
    for name in [MAIN, "store.db-wal", "store.db-shm"] {
        let file = directory.path().join(name);
        if file.exists() {
            fs::set_permissions(file, fs::Permissions::from_mode(0o600))?;
        }
    }
    install_owner_store_namespace_v1(directory.path(), MAIN)?;
    let credentials = private_directory()?;
    if let Some(label) = options.credential {
        write_credential(&credentials, label)?;
    }
    Ok(Fixture {
        release: Release(directory.path().to_owned()),
        directory,
        credentials,
        path,
    })
}

fn composition() -> GatewayServeCompositionV1 {
    GatewayServeCompositionV1 {
        tcp_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        owntracks_owner_key: None,
        fork_admission_socket: None,
        ledger_source: None,
        network_grants: BTreeSet::new(),
    }
}

async fn start_at(
    fixture: &Fixture,
    sqlite_path: &str,
) -> Result<ProfileServedV1, ProfileServeErrorV1> {
    start_owner_store_gateway(ProfileServeInputsV1 {
        sqlite_path,
        credential_directory: fixture.credentials.path(),
        profile: GatewayModeProfileIdV1::Local,
        composition: composition(),
    })
    .await
}

async fn start(fixture: &Fixture) -> Result<ProfileServedV1, ProfileServeErrorV1> {
    start_at(fixture, &fixture.path).await
}

async fn refusal(fixture: &Fixture) -> TestResult<ProfileServeErrorV1> {
    start(fixture)
        .await
        .err()
        .ok_or_else(|| "the startup was not refused".into())
}

async fn serve_and_shutdown(fixture: &Fixture) -> TestResult {
    let served = start(fixture).await.map_err(|error| error.to_string())?;
    served.gateway.shutdown().await?;
    Ok(())
}

/// The store opens again once its locks are released: the refused startup
/// closed its connection, so the identity claim is free.
fn reopens(fixture: &Fixture) -> TestResult {
    release_retired_roots_in(fixture.directory.path());
    let composed = OwnerStoreRootGuardV1::lock_leased(fixture.directory.path(), MAIN)
        .map_err(|error| error.to_string())?
        .open(Arc::new(OwnerStoreContextV1::default()))
        .map_err(|refusal| refusal.to_string())?;
    composed.store.close().map_err(|_| "close refused")?;
    release_retired_roots_in(fixture.directory.path());
    Ok(())
}

#[tokio::test]
async fn a_complete_store_starts_and_a_clean_shutdown_releases_it() -> TestResult {
    let fixture = fixture(&Options::complete())?;
    serve_and_shutdown(&fixture).await?;
    fixture.release.run();
    serve_and_shutdown(&fixture).await?;
    Ok(())
}

#[tokio::test]
async fn the_signer_epoch_is_the_registrys_active_epoch() -> TestResult {
    let fixture = fixture(&Options {
        registered: Some((7, SEED)),
        ..Options::complete()
    })?;
    serve_and_shutdown(&fixture).await?;
    Ok(())
}

#[tokio::test]
async fn a_store_path_without_an_absolute_directory_and_a_file_name_is_refused() -> TestResult {
    let fixture = fixture(&Options::complete())?;
    let directory = fixture.directory.path().to_string_lossy().into_owned();
    for path in [
        MAIN.to_owned(),
        format!("relative/{MAIN}"),
        format!("{directory}/"),
        String::new(),
    ] {
        let refused = start_at(&fixture, &path).await.err();
        assert!(
            matches!(refused, Some(ProfileServeErrorV1::StorePath)),
            "{path}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_unusable_credential_directory_refuses_before_the_store_is_touched() -> TestResult {
    let fixture = fixture(&Options {
        credential: None,
        ..Options::complete()
    })?;
    assert!(matches!(
        refusal(&fixture).await?,
        ProfileServeErrorV1::Credential(_)
    ));
    let missing = start_owner_store_gateway(ProfileServeInputsV1 {
        sqlite_path: &fixture.path,
        credential_directory: &fixture.directory.path().join("missing"),
        profile: GatewayModeProfileIdV1::Local,
        composition: composition(),
    })
    .await
    .err();
    assert!(matches!(missing, Some(ProfileServeErrorV1::Credential(_))));
    write_credential(&fixture.credentials, SEED)?;
    serve_and_shutdown(&fixture).await?;
    Ok(())
}

#[tokio::test]
async fn a_held_lease_refuses_the_startup_and_nothing_is_left_held() -> TestResult {
    let fixture = fixture(&Options::complete())?;
    let holder = OwnerStoreRootGuardV1::lock_leased(fixture.directory.path(), MAIN)
        .map_err(|error| error.to_string())?;
    assert!(matches!(
        refusal(&fixture).await?,
        ProfileServeErrorV1::Store(OwnerStoreCompositionErrorV1::Lease(_))
    ));
    drop(holder);
    serve_and_shutdown(&fixture).await?;
    Ok(())
}

#[tokio::test]
async fn an_unbound_store_does_not_open() -> TestResult {
    let fixture = fixture(&Options {
        bound: None,
        ..Options::complete()
    })?;
    assert!(matches!(
        refusal(&fixture).await?,
        ProfileServeErrorV1::Store(OwnerStoreCompositionErrorV1::Store(_))
    ));
    Ok(())
}

#[tokio::test]
async fn a_store_without_an_active_signer_refuses_and_is_closed() -> TestResult {
    let fixture = fixture(&Options {
        registered: None,
        ..Options::complete()
    })?;
    assert!(matches!(
        refusal(&fixture).await?,
        ProfileServeErrorV1::NoActiveSigner
    ));
    reopens(&fixture)
}

#[tokio::test]
async fn a_seed_the_registry_does_not_hold_refuses_and_is_closed() -> TestResult {
    let fixture = fixture(&Options {
        credential: Some(SEED + 1),
        ..Options::complete()
    })?;
    assert!(matches!(
        refusal(&fixture).await?,
        ProfileServeErrorV1::Signer(_)
    ));
    reopens(&fixture)
}

#[tokio::test]
async fn a_store_bound_to_another_mode_refuses_and_is_closed() -> TestResult {
    let fixture = fixture(&Options {
        bound: Some(GatewayModeProfileIdV1::AirGapped),
        ..Options::complete()
    })?;
    assert!(matches!(
        refusal(&fixture).await?,
        ProfileServeErrorV1::Mode(_)
    ));
    reopens(&fixture)
}

#[tokio::test]
async fn a_store_without_a_local_principal_refuses_and_is_closed() -> TestResult {
    let fixture = fixture(&Options {
        principal: false,
        ..Options::complete()
    })?;
    assert!(matches!(
        refusal(&fixture).await?,
        ProfileServeErrorV1::NoLocalPrincipal
    ));
    reopens(&fixture)
}

#[test]
fn every_refusal_has_a_fixed_text() {
    for (error, text) in [
        (
            ProfileServeErrorV1::StorePath,
            "the owner store path must be an absolute file path",
        ),
        (
            ProfileServeErrorV1::NoLeaseGeneration,
            "the owner store opened without a consent lease generation",
        ),
        (
            ProfileServeErrorV1::NoActiveSigner,
            "the owner store has no active Gateway revocation signer",
        ),
        (
            ProfileServeErrorV1::NoLocalPrincipal,
            "the owner store records no local principal",
        ),
        (
            ProfileServeErrorV1::LocalPrincipal(io::Error::other("closed")),
            "the local principal could not be loaded: closed",
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
}
