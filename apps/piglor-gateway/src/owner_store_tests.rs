#![cfg(any(test, feature = "test-support"))]
#![cfg(test)]
use super::*;
use piglor_gateway::{
    local_principal::{provision_local_principal, LocalPrincipalProvisionV1},
    GatewayOperationV1,
};
use pos_core::{EntityId, PrincipalRefV1};
use pos_store::{
    owner_store_binding::{release_claimed_identity_for_test, OwnerStoreContextV1},
    owner_store_composition::{
        reclaim_retained_connections_for_test, release_retired_roots_in, OwnerStoreRootGuardV1,
    },
    sqlite::SqliteStore,
};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    sync::Arc,
    time::Duration,
};

type TestResult<T = ()> = Result<T, RunError>;

const MAIN: &str = "gateway.db";
const SIGNER_CREDENTIAL: &str = "pigloros.gateway-revocation-signer";
const HEALTH: &str = "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
const ANONYMOUS_CREATE: &str = "POST /v1/timelines HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"name\":\"local\"}";

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

fn parsed(items: &[&str]) -> TestResult<ServeArgs> {
    parse_serve_args(&args(items))
}

fn refused(items: &[&str]) -> TestResult<String> {
    parse_serve_args(&args(items))
        .err()
        .map(|error| error.to_string())
        .ok_or_else(|| "the arguments were accepted".into())
}

#[test]
fn the_owner_store_flag_needs_an_sqlite_path_and_is_given_once() -> TestResult {
    let accepted = parsed(&["--owner-store", "127.0.0.1:0", "/private/gateway.db"])?;
    assert!(accepted.owner_store);
    assert!(accepted.uses_credentials());
    assert_eq!(accepted.sqlite_path.as_deref(), Some("/private/gateway.db"));
    assert!(!parsed(&["127.0.0.1:0", "/private/gateway.db"])?.owner_store);
    assert_eq!(
        refused(&["--owner-store"])?,
        "--owner-store requires an SQLite path"
    );
    assert_eq!(
        refused(&["--owner-store", "--owner-store", "/private/gateway.db"])?,
        "Owner store option may be specified once"
    );
    Ok(())
}

#[test]
fn the_owner_store_flag_refuses_every_other_store_composition() -> TestResult {
    let combined =
        "--owner-store cannot be combined with OwnTracks ingress, Fork admission or Local erasure";
    for other in [
        &["--owntracks-owner-key", "/private/owner.key"][..],
        &["--require-local-fork-authority"][..],
        &["--require-local-erasure"][..],
    ] {
        let mut items = vec!["--owner-store", "127.0.0.1:0", "/private/gateway.db"];
        items.extend_from_slice(other);
        assert_eq!(refused(&items)?, combined);
    }
    Ok(())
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

struct OwnerStore {
    _release: Release,
    directory: tempfile::TempDir,
    credentials: tempfile::TempDir,
    path: String,
    actor: EntityId,
}

fn private_directory() -> TestResult<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?)
}

fn restrict(directory: &Path) -> TestResult {
    for name in [MAIN, "gateway.db-wal", "gateway.db-shm"] {
        let file = directory.join(name);
        if file.exists() {
            fs::set_permissions(file, fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

/// A store that went through the operator order: bound by a first serve,
/// provisioned with its Local Principal, then installed with its signer.
async fn owner_store() -> TestResult<OwnerStore> {
    let directory = private_directory()?;
    let path = directory.path().join(MAIN).display().to_string();
    serve("127.0.0.1:0".parse()?, Some(path.as_str()), async {}).await?;
    let actor = EntityId::new();
    provision_local_principal(
        &mut SqliteStore::open(&path)?,
        &LocalPrincipalProvisionV1::try_new(
            &PrincipalRefV1::try_new([9; 16], "local")?,
            [actor],
            [GatewayOperationV1::CREATE_TIMELINE],
        )?,
    )
    .map_err(|error| error.to_string())?;
    restrict(directory.path())?;
    let credentials = private_directory()?;
    let seed = credentials.path().join(SIGNER_CREDENTIAL);
    fs::write(&seed, [3_u8; 32])?;
    fs::set_permissions(&seed, fs::Permissions::from_mode(0o400))?;
    piglor_gateway::store_installation::execute(
        std::slice::from_ref(&path),
        Some(credentials.path()),
    )
    .map_err(|error| error.to_string())?;
    Ok(OwnerStore {
        _release: Release(directory.path().to_owned()),
        directory,
        credentials,
        path,
        actor,
    })
}

fn owner_store_request(store: &OwnerStore, addr: SocketAddr) -> ServeRequest {
    let mut request = local_request(addr, Some(&store.path), None);
    request.args.owner_store = true;
    request
}

async fn exchange(addr: SocketAddr, request: String) -> TestResult<String> {
    tokio::task::spawn_blocking(move || -> TestResult<String> {
        let mut stream = std::net::TcpStream::connect(addr)?;
        stream.write_all(request.as_bytes())?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        Ok(response)
    })
    .await?
}

async fn free_address() -> TestResult<SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    Ok(listener.local_addr()?)
}

async fn listening(
    addr: SocketAddr,
    server: &mut tokio::task::JoinHandle<TestResult>,
) -> TestResult {
    for _ in 0..200 {
        if server.is_finished() {
            return Err(format!("the serve ended before it listened: {:?}", server.await).into());
        }
        if exchange(addr, HEALTH.to_owned()).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err("the serve never listened".into())
}

fn reopens(store: &OwnerStore) -> TestResult {
    release_retired_roots_in(store.directory.path());
    let composed = OwnerStoreRootGuardV1::lock_leased(store.directory.path(), MAIN)
        .map_err(|error| error.to_string())?
        .open(Arc::new(OwnerStoreContextV1::default()))
        .map_err(|refusal| refusal.to_string())?;
    composed
        .store
        .close()
        .map_err(|_| "the close was refused")?;
    release_retired_roots_in(store.directory.path());
    Ok(())
}

#[tokio::test]
async fn the_owner_store_serve_admits_its_principal_and_ends_with_a_clean_close() -> TestResult {
    let store = owner_store().await?;
    let addr = free_address().await?;
    let request = owner_store_request(&store, addr);
    let credentials = store.credentials.path().to_owned();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let mut server = tokio::spawn(async move {
        serve_request(
            &request,
            Some(&credentials),
            async move {
                match stopped.await {
                    Ok(()) | Err(_) => {}
                }
            },
            LedgerEnvironment::default(),
        )
        .await
    });
    listening(addr, &mut server).await?;
    let admitted = format!(
        "POST /v1/timelines HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nx-piglor-actor-entity: {}\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{{\"name\":\"local\"}}",
        store.actor
    );
    let created = exchange(addr, admitted).await?;
    assert!(created.starts_with("HTTP/1.1 201 Created"), "{created}");
    let anonymous = exchange(addr, ANONYMOUS_CREATE.to_owned()).await?;
    assert!(
        anonymous.starts_with("HTTP/1.1 401 Unauthorized"),
        "{anonymous}"
    );
    match stop.send(()) {
        Ok(()) | Err(()) => {}
    }
    server.await??;
    reopens(&store)
}

#[tokio::test]
async fn a_taken_listen_address_ends_the_owner_store_serve_with_a_clean_close() -> TestResult {
    let store = owner_store().await?;
    let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let request = owner_store_request(&store, taken.local_addr()?);
    let credentials = store.credentials.path().to_owned();
    let refusal = serve_refusal(&request, Some(&credentials)).await?;
    assert!(!refusal.is_empty());
    drop(taken);
    reopens(&store)
}

async fn serve_refusal(request: &ServeRequest, credentials: Option<&Path>) -> TestResult<String> {
    serve_request(
        request,
        credentials,
        std::future::pending(),
        LedgerEnvironment::default(),
    )
    .await
    .err()
    .map(|error| error.to_string())
    .ok_or_else(|| "the serve was accepted".into())
}

#[tokio::test]
async fn an_owner_store_serve_needs_its_path_and_its_credentials() -> TestResult {
    let credentials = tempfile::tempdir()?;
    let mut request = local_request("127.0.0.1:0".parse()?, None, None);
    request.args.owner_store = true;
    let no_path = serve_refusal(&request, Some(credentials.path())).await?;
    assert_eq!(no_path, "--owner-store requires an SQLite path");
    let mut request = local_request("127.0.0.1:0".parse()?, Some("/private/gateway.db"), None);
    request.args.owner_store = true;
    let no_credentials = serve_refusal(&request, None).await?;
    assert!(no_credentials.contains("CREDENTIALS_DIRECTORY"));
    Ok(())
}

#[tokio::test]
async fn an_unusable_signer_credential_refuses_the_serve_and_releases_the_store() -> TestResult {
    let store = owner_store().await?;
    fs::remove_file(store.credentials.path().join(SIGNER_CREDENTIAL))?;
    let request = owner_store_request(&store, "127.0.0.1:0".parse()?);
    serve_refusal(&request, Some(store.credentials.path())).await?;
    reopens(&store)
}

#[tokio::test]
async fn the_ledger_loads_before_the_store_is_locked() -> TestResult {
    let store = owner_store().await?;
    let ledger = tempfile::tempdir()?;
    let predictions = ledger.path().join("predictions");
    fs::create_dir_all(&predictions)?;
    fs::write(predictions.join("invalid.toml"), "not valid = [")?;
    let environment = LedgerEnvironment {
        source: Some(ledger.path().as_os_str().to_owned()),
        write_enabled: false,
    };
    let expected = load_ledger_with_environment(environment.clone())
        .map(|_| ())
        .err()
        .ok_or("the ledger was accepted")?
        .to_string();
    let unusable = tempfile::tempdir()?;
    let request = owner_store_request(&store, "127.0.0.1:0".parse()?);
    let refusal = serve_request(
        &request,
        Some(unusable.path()),
        std::future::pending(),
        environment,
    )
    .await
    .err()
    .ok_or("the serve was accepted")?;
    assert_eq!(refusal.to_string(), expected);
    reopens(&store)
}

#[test]
fn the_owner_store_serve_reads_the_unit_credentials_before_the_store() -> TestResult {
    let directory = tempfile::tempdir()?;
    let database = directory.path().join(MAIN);
    let serve_args = args(&[
        "piglor-gateway",
        "serve",
        "--profile",
        "gateway-mode-local-v1",
        "--owner-store",
        "127.0.0.1:0",
        &database.display().to_string(),
    ]);
    for (credentials, text) in [
        (None, "CREDENTIALS_DIRECTORY"),
        (Some(OsString::from("/private/other")), "does not match"),
    ] {
        let error = run_with_args_and_shutdown_with_environment_and_credentials(
            &serve_args,
            Box::pin(async {}),
            LedgerEnvironment::default(),
            credentials,
        )
        .err()
        .ok_or("the serve was accepted")?;
        assert!(error.to_string().contains(text), "{error}");
    }
    assert!(!database.exists());
    Ok(())
}
