#![cfg(any(test, feature = "test-support"))]
#![cfg(test)]
use super::*;
use crate::{
    local_principal::{provision_local_principal, LocalPrincipalProvisionV1},
    mode_profile::bind_test_store,
    GatewayOperationV1,
};
use pos_core::{
    deletion_receipt, EntityId, Hash, KeyDestructionRequestV1, KeyRegistrationV1,
    KeyRegistryStateV1, PrincipalRefV1,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_store::{
    owner_store_binding::release_claimed_identity_for_test,
    owner_store_composition::{
        reclaim_retained_connections_for_test, release_retired_roots_in, OwnerStoreRootGuardV1,
    },
    owner_store_installation::install_owner_store_namespace_v1,
    owner_store_mode_lock::OwnerStoreModeLockKindV1,
    sqlite::{qualified_host_store::StoreRefusalV1, SqliteStore},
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
    registered: Vec<(u64, u8)>,
    destroyed: bool,
    credential: Option<u8>,
}

impl Options {
    fn complete() -> Self {
        Self {
            bound: Some(GatewayModeProfileIdV1::Local),
            principal: true,
            registered: vec![(1, SEED)],
            destroyed: false,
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

fn registration((epoch, label): (u64, u8)) -> KeyRegistrationV1 {
    let key = SigningKeyMaterial::from_seed(&[label; 32]);
    KeyRegistrationV1::new(
        gateway_revocation_signer_identity_v1(epoch),
        key.material_digest(),
        Some(key.public_verification_key()),
    )
}

fn destroy(
    store: &mut SqliteStore,
    registry: &mut KeyRegistryStateV1,
    (epoch, label): (u64, u8),
) -> TestResult {
    let request = KeyDestructionRequestV1 {
        identity: gateway_revocation_signer_identity_v1(epoch),
        expected_material_digest: SigningKeyMaterial::from_seed(&[label; 32]).material_digest(),
        authorization_digest: Hash::from_bytes([5; 32]),
    };
    registry.begin_key_destruction(request)?;
    store.save_key_registry(registry)?;
    registry.complete_key_destruction(request, deletion_receipt(&request))?;
    store.save_key_registry(registry)?;
    Ok(())
}

fn register(store: &mut SqliteStore, options: &Options) -> TestResult {
    if options.registered.is_empty() {
        return Ok(());
    }
    let mut registry = KeyRegistryStateV1::new();
    for registered in &options.registered {
        registry.register_key(registration(*registered))?;
    }
    store.save_key_registry(&registry)?;
    if let Some(last) = options.registered.last().filter(|_| options.destroyed) {
        destroy(store, &mut registry, *last)?;
    }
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
    register(&mut store, options)?;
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
        listed_hosts: BTreeSet::new(),
        bundle: None,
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
        segment_rollover: SegmentRolloverV1::Active,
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
        registered: vec![(7, SEED)],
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
        segment_rollover: SegmentRolloverV1::Active,
    })
    .await
    .err();
    assert!(matches!(missing, Some(ProfileServeErrorV1::Credential(_))));
    write_credential(&fixture.credentials, SEED)?;
    serve_and_shutdown(&fixture).await?;
    Ok(())
}

#[test]
fn the_host_over_the_owner_store_takes_the_chosen_rollover() -> TestResult {
    let fixture = fixture(&Options::complete())?;
    for rollover in [SegmentRolloverV1::Off, SegmentRolloverV1::Active] {
        let PreparedHostV1 { host, .. } = prepare_host(ProfileServeInputsV1 {
            sqlite_path: &fixture.path,
            credential_directory: fixture.credentials.path(),
            profile: GatewayModeProfileIdV1::Local,
            composition: composition(),
            segment_rollover: rollover,
        })
        .map_err(|error| error.to_string())?;
        assert_eq!(host.segment_rollover_for_test(), rollover);
        host.close().map_err(|_| "close refused")?;
        fixture.release.run();
    }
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
        registered: Vec::new(),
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

#[tokio::test]
async fn a_destroyed_signer_leaves_no_active_signer_and_the_store_is_closed() -> TestResult {
    let fixture = fixture(&Options {
        destroyed: true,
        ..Options::complete()
    })?;
    assert!(matches!(
        refusal(&fixture).await?,
        ProfileServeErrorV1::NoActiveSigner
    ));
    reopens(&fixture)
}

#[tokio::test]
async fn a_seed_of_an_inactive_epoch_refuses_and_is_closed() -> TestResult {
    let fixture = fixture(&Options {
        registered: vec![(1, SEED), (2, SEED + 1)],
        ..Options::complete()
    })?;
    assert!(matches!(
        refusal(&fixture).await?,
        ProfileServeErrorV1::Signer(_)
    ));
    reopens(&fixture)
}

#[test]
fn an_unreadable_registry_is_not_an_absent_signer() -> TestResult {
    let fixture = fixture(&Options::complete())?;
    let composed = open_leased_owner_store_v1(
        fixture.directory.path(),
        MAIN,
        Arc::new(OwnerStoreContextV1::default()),
    )
    .map_err(|error| error.to_string())?;
    let (view, _) = leased_view(composed).map_err(|error| error.to_string())?;
    let credentials = open_exact_credentials(
        fixture.credentials.path(),
        &[GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME],
        rustix::process::geteuid().as_raw(),
    )?;
    view.refuse_from_call_for_test(1, StoreRefusalV1::Quarantined);
    assert!(matches!(
        load_signer(&view, &credentials),
        Err(ProfileServeErrorV1::RegistryUnavailable)
    ));
    let _closed = view.close();
    Ok(())
}

#[test]
fn a_composition_without_a_lease_generation_is_closed() -> TestResult {
    let fixture = fixture(&Options::complete())?;
    let composed = OwnerStoreRootGuardV1::lock_lease_free(
        fixture.directory.path(),
        MAIN,
        OwnerStoreModeLockKindV1::Shared,
    )
    .map_err(|error| error.to_string())?
    .open(Arc::new(OwnerStoreContextV1::default()))
    .map_err(|refusal| refusal.to_string())?;
    assert!(matches!(
        leased_view(composed).err(),
        Some(ProfileServeErrorV1::NoLeaseGeneration)
    ));
    reopens(&fixture)
}

#[test]
fn a_host_refusal_keeps_its_own_text() {
    let host = ProfileServeErrorV1::from(ErasureHostErrorV1::AdapterFailure);
    assert!(matches!(host, ProfileServeErrorV1::Host(_)));
    assert_eq!(
        host.to_string(),
        ErasureHostErrorV1::AdapterFailure.to_string()
    );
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
            ProfileServeErrorV1::RegistryUnavailable,
            "the owner store key registry cannot be read",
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
        (
            ProfileServeErrorV1::Startup(ProfileStartupErrorV1::HostNotReconciled),
            "the erasure host is not ready with reconciled fence rows",
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
}
