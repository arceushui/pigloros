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

mod provisioning {
    use super::*;
    use crate::local_principal::{
        load_local_principal,
        owner_seed::{recorded_consented_chains, seed_owner_grants},
        provision_on_host,
    };
    use pos_store::sqlite::gateway_consent_lease::GatewayConsentLeaseErrorV1;
    use std::{
        io::{BufRead, BufReader, Read},
        path::Path,
        process::{Child, Command, ExitStatus, Stdio},
        sync::mpsc::{self, Receiver},
        time::{Duration, Instant},
    };

    const HOLDER_STORE: &str = "PIGLOROS_OWNER_STORE_HOLDER_PATH";
    const HOLDER_CREDENTIALS: &str = "PIGLOROS_OWNER_STORE_HOLDER_CREDENTIALS";
    const SERVING: &str = "OWNER-STORE-SERVING";
    /// The bound on each wait for the holder; only a broken child reaches it.
    const BOUND: Duration = Duration::from_mins(2);

    const DOCUMENT: &str = r#"
principal_id = "01JC0GATEWAYQ0CA1PR1NC1PA1"
trust_domain = "local"
actor_entity_ids = ["01JC0GATEWAYQ0CA1ACT0R0000"]
operations = ["consent.revoke", "session.read", "timeline.create"]
"#;

    const CONSENT: &str = r#"
[consent]
subject_entity_id = "01JC0GATEWAYQ0CA1ACT0R0000"
grantee_entity_id = "01JC0GATEWAYQ0CA1ACT0R0000"

[[consent.grants]]
purpose = "operation"
data_categories = ["timeline"]
export_permitted = false
fork_permitted = false
"#;

    /// The provisioning unit's credential directory with `document`.
    fn provisioning_credentials(document: &[u8]) -> TestResult<tempfile::TempDir> {
        let directory = private_directory()?;
        write_credential(&directory, SEED)?;
        let file = directory.path().join(LOCAL_PRINCIPAL_CREDENTIAL_NAME);
        fs::write(&file, document)?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o400))?;
        Ok(directory)
    }

    /// An installed store that records no Local Principal.
    fn unprovisioned() -> TestResult<Fixture> {
        fixture(&Options {
            principal: false,
            ..Options::complete()
        })
    }

    async fn provision(fixture: &Fixture, credentials: &Path) -> Result<(), ProfileServeErrorV1> {
        provision_owner_store_local_principal(&fixture.path, credentials).await
    }

    /// The second process, killed and reaped when dropped.
    struct Holder {
        child: Child,
        lines: Receiver<String>,
    }

    impl Holder {
        /// Serve the store of `fixture` in a second process.
        fn spawn(fixture: &Fixture) -> TestResult<Self> {
            let test = "profile_serve::tests::provisioning::holder_process";
            let mut child = Command::new(std::env::current_exe()?)
                .args(["--exact", test, "--nocapture"])
                .env(HOLDER_STORE, &fixture.path)
                .env(HOLDER_CREDENTIALS, fixture.credentials.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            let stdout = child.stdout.take();
            let (sender, lines) = mpsc::channel();
            let holder = Self { child, lines };
            let stdout = BufReader::new(stdout.ok_or("no holder output")?);
            std::thread::spawn(move || {
                stdout
                    .lines()
                    .map_while(Result::ok)
                    .try_for_each(|line| sender.send(line))
            });
            Ok(holder)
        }

        fn wait_until_serving(&self) -> TestResult {
            let deadline = Instant::now() + BOUND;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if self.lines.recv_timeout(left)?.contains(SERVING) {
                    return Ok(());
                }
            }
        }

        /// End the holder's standard input and wait for it to exit.
        fn finish(&mut self) -> TestResult<ExitStatus> {
            drop(self.child.stdin.take());
            let deadline = Instant::now() + BOUND;
            while Instant::now() < deadline {
                if let Some(status) = self.child.try_wait()? {
                    return Ok(status);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err("the holder did not exit".into())
        }
    }

    impl Drop for Holder {
        fn drop(&mut self) {
            self.child.kill().ok();
            self.child.wait().ok();
        }
    }

    /// Whether the store records a Local Principal, and how many
    /// consent-bound chains.
    fn recorded(fixture: &Fixture) -> TestResult<(bool, usize)> {
        release_retired_roots_in(fixture.directory.path());
        let (view, _) = open_view(fixture.directory.path(), MAIN)?;
        let mut host = open_host(view)?;
        let recorded = host.command_sender()?.with_scheduled_admission(|ports| {
            load_local_principal(&*ports).and_then(|principal| {
                recorded_consented_chains(&*ports).map(|chains| (principal.is_some(), chains))
            })
        })??;
        host.close().map_err(|_| "close refused")?;
        release_retired_roots_in(fixture.directory.path());
        Ok(recorded)
    }

    /// The second process: serve the store named in the environment until
    /// standard input ends.
    #[tokio::test]
    async fn holder_process() -> TestResult {
        let (Some(path), Some(credentials)) = (
            std::env::var_os(HOLDER_STORE),
            std::env::var_os(HOLDER_CREDENTIALS),
        ) else {
            return Ok(());
        };
        let served = start_owner_store_gateway(ProfileServeInputsV1 {
            sqlite_path: &path.to_string_lossy(),
            credential_directory: Path::new(&credentials),
            profile: GatewayModeProfileIdV1::Local,
            composition: composition(),
        })
        .await?;
        std::io::Write::write_all(&mut std::io::stdout(), format!("\n{SERVING}\n").as_bytes())?;
        std::io::stdin().read_to_end(&mut Vec::new())?;
        served.gateway.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn provisioning_is_refused_while_a_serve_holds_the_store() -> TestResult {
        let fixture = fixture(&Options::complete())?;
        let unit = provisioning_credentials(DOCUMENT.as_bytes())?;
        let mut holder = Holder::spawn(&fixture)?;
        holder.wait_until_serving()?;
        let refused = provision(&fixture, unit.path()).await;
        assert!(
            matches!(
                refused,
                Err(ProfileServeErrorV1::Store(
                    OwnerStoreCompositionErrorV1::Lease(GatewayConsentLeaseErrorV1::LeaseHeld)
                ))
            ),
            "{refused:?}"
        );
        assert!(holder.finish()?.success());
        // The fixture's store records another Principal, so the stopped store
        // answers with the document's own refusal.
        assert!(matches!(
            provision(&fixture, unit.path()).await,
            Err(ProfileServeErrorV1::Provision(
                ProfileProvisionErrorV1::Provision(_)
            ))
        ));
        reopens(&fixture)
    }

    #[tokio::test]
    async fn provisioning_succeeds_once_the_serve_has_stopped() -> TestResult {
        let fixture = unprovisioned()?;
        let unit = provisioning_credentials(DOCUMENT.as_bytes())?;
        let holder = OwnerStoreRootGuardV1::lock_leased(fixture.directory.path(), MAIN)?;
        assert!(matches!(
            provision(&fixture, unit.path()).await,
            Err(ProfileServeErrorV1::Store(
                OwnerStoreCompositionErrorV1::Lease(_)
            ))
        ));
        drop(holder);
        provision(&fixture, unit.path()).await?;
        assert_eq!(recorded(&fixture)?, (true, 0));
        provision(&fixture, unit.path()).await?;
        release_retired_roots_in(fixture.directory.path());
        serve_and_shutdown(&fixture).await?;
        Ok(())
    }

    #[tokio::test]
    async fn the_second_phase_commits_the_consent_bound_grants() -> TestResult {
        let document = format!("{DOCUMENT}{CONSENT}");
        let parsed = LocalPrincipalProvisionV1::from_toml(&document)?;
        let directory = private_directory()?;
        let path = directory.path().join(MAIN).to_string_lossy().into_owned();
        bind_test_store(
            &mut SqliteStore::open(&path)?,
            GatewayModeProfileIdV1::Local,
        )?;
        let mut host = crate::startup::open_recovered_erasure_host(
            pos_store::StoreConfig::Sqlite { path: path.clone() },
            crate::startup::GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        provision_on_host(&mut host, &parsed)?;
        drop(host);
        seed_owner_grants(&path, &parsed).map_err(|error| error.to_string())?;
        let mut store = SqliteStore::open(&path)?;
        let mut registry = store.load_key_registry()?.ok_or("no registry")?;
        registry.register_key_for_fixture(registration((1, SEED)))?;
        store.save_key_registry(&registry)?;
        drop(store);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        install_owner_store_namespace_v1(directory.path(), MAIN)?;
        let fixture = Fixture {
            release: Release(directory.path().to_owned()),
            directory,
            credentials: private_directory()?,
            path,
        };
        let unit = provisioning_credentials(document.as_bytes())?;
        provision(&fixture, unit.path()).await?;
        assert_eq!(recorded(&fixture)?, (true, 1));
        Ok(())
    }

    #[tokio::test]
    async fn the_unit_credentials_must_be_exactly_the_document_and_the_signer() -> TestResult {
        let fixture = unprovisioned()?;
        assert!(matches!(
            provision(&fixture, fixture.credentials.path()).await,
            Err(ProfileServeErrorV1::Credential(_))
        ));
        let oversized = vec![b'#'; MAX_LOCAL_PRINCIPAL_CREDENTIAL_BYTES + 1];
        let unit = provisioning_credentials(&oversized)?;
        assert!(matches!(
            provision(&fixture, unit.path()).await,
            Err(ProfileServeErrorV1::Credential(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn an_invalid_document_is_refused_before_the_store_is_locked() -> TestResult {
        let fixture = unprovisioned()?;
        let holder = OwnerStoreRootGuardV1::lock_leased(fixture.directory.path(), MAIN)?;
        for document in [&b"not = a principal"[..], &[0xff]] {
            let unit = provisioning_credentials(document)?;
            let refused = provision(&fixture, unit.path()).await;
            assert_eq!(
                refused.err().map(|error| error.to_string()).as_deref(),
                Some(
                    "the local principal document is invalid: \
                     Local Principal provisioning document is invalid"
                )
            );
        }
        drop(holder);
        Ok(())
    }

    #[tokio::test]
    async fn provisioning_refuses_a_store_without_an_active_signer_and_closes_it() -> TestResult {
        let fixture = fixture(&Options {
            registered: Vec::new(),
            ..Options::complete()
        })?;
        let unit = provisioning_credentials(DOCUMENT.as_bytes())?;
        assert!(matches!(
            provision(&fixture, unit.path()).await,
            Err(ProfileServeErrorV1::NoActiveSigner)
        ));
        reopens(&fixture)
    }
}
