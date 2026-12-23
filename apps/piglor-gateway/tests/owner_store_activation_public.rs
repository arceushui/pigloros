//! Activation of the owner store on Linux, through the public seams of the
//! Gateway and without its `test-support` feature: the binary binds the store,
//! the installation command installs it, and the Gateway starts over it under
//! its lease.
#![cfg(target_os = "linux")]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;
    use std::fs::{self, Permissions};
    use std::io::{BufRead, BufReader};
    use std::net::SocketAddr;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use piglor_gateway::local_principal::provision_local_principal_from_credentials;
    use piglor_gateway::mode_profile::{GatewayModeProfileIdV1, GatewayServeCompositionV1};
    use piglor_gateway::operation::ACTOR_ENTITY_HEADER;
    use piglor_gateway::profile_serve::{
        start_owner_store_gateway, ProfileServeErrorV1, ProfileServeInputsV1, ProfileServedV1,
    };
    use piglor_gateway::store_installation::execute;
    use piglor_gateway::{router_for_addr, AppState, LedgerConfig};
    use pos_core::EntityId;
    use rustix::process::{kill_process, Pid, Signal};
    use tower::ServiceExt as _;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const GATEWAY: &str = env!("CARGO_BIN_EXE_piglor-gateway");
    const MAIN: &str = "store.db";
    const SIGNER: &str = "pigloros.gateway-revocation-signer";
    const PRINCIPAL: &str = "pigloros.local-principal";

    fn private_directory() -> TestResult<tempfile::TempDir> {
        Ok(tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()?)
    }

    /// A credential directory holding exactly the credential `name`.
    fn credential(name: &str, bytes: &[u8]) -> TestResult<tempfile::TempDir> {
        let directory = private_directory()?;
        let file = directory.path().join(name);
        fs::write(&file, bytes)?;
        fs::set_permissions(&file, Permissions::from_mode(0o400))?;
        Ok(directory)
    }

    /// Serve the store without the owner store, which creates it and binds its
    /// execution mode, then stop it cleanly.
    fn bind_by_serving(path: &str) -> TestResult {
        let mut child = Command::new(GATEWAY)
            .args(["serve", "--profile", "local", "127.0.0.1:0", path])
            .stderr(Stdio::piped())
            .spawn()?;
        let stderr = child.stderr.take().ok_or("no standard error")?;
        let mut lines = BufReader::new(stderr).lines();
        let listening = lines.any(|line| line.is_ok_and(|line| line.contains("listening on")));
        kill_process(Pid::from_child(&child), Signal::INT)?;
        let status = child.wait()?;
        assert!(listening, "the Gateway never listened");
        assert!(status.success(), "{status}");
        Ok(())
    }

    /// An installed store, with `actor` as the Local Principal's actor when one
    /// is given.
    struct Installed {
        /// Keeps the store's directory until the test ends.
        _directory: tempfile::TempDir,
        signer: tempfile::TempDir,
        path: String,
    }

    impl Installed {
        fn new(actor: Option<EntityId>) -> TestResult<Self> {
            let directory = private_directory()?;
            let path = directory.path().join(MAIN).to_string_lossy().into_owned();
            bind_by_serving(&path)?;
            for name in [MAIN, "store.db-wal", "store.db-shm"] {
                let file = directory.path().join(name);
                if file.exists() {
                    fs::set_permissions(file, Permissions::from_mode(0o600))?;
                }
            }
            if let Some(actor) = actor {
                let document = format!(
                    "principal_id = \"01JC0GATEWAYQ0CA1PR1NC1PA1\"\n\
                     trust_domain = \"local\"\n\
                     actor_entity_ids = [\"{}\"]\n\
                     operations = [\"timeline.create\", \"timeline.events.read\"]\n",
                    actor.inner()
                );
                let principal = credential(PRINCIPAL, document.as_bytes())?;
                provision_local_principal_from_credentials(&path, principal.path())?;
            }
            let signer = credential(SIGNER, &[7; 32])?;
            // The command of the installer unit: the binary accepts only that
            // unit's credential directory.
            assert_eq!(
                execute(std::slice::from_ref(&path), Some(signer.path()))?,
                "Owner store installed"
            );
            Ok(Self {
                _directory: directory,
                signer,
                path,
            })
        }

        async fn start(&self) -> Result<ProfileServedV1, ProfileServeErrorV1> {
            start_owner_store_gateway(ProfileServeInputsV1 {
                sqlite_path: &self.path,
                credential_directory: self.signer.path(),
                profile: GatewayModeProfileIdV1::Local,
                composition: GatewayServeCompositionV1 {
                    tcp_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                    owntracks_owner_key: None,
                    fork_admission_socket: None,
                    ledger_source: None,
                    network_grants: BTreeSet::new(),
                },
            })
            .await
        }
    }

    #[tokio::test]
    async fn the_gateway_serves_the_installed_store() -> TestResult {
        let actor = EntityId::new();
        let store = Installed::new(Some(actor))?;

        let served = store.start().await.map_err(|error| error.to_string())?;
        let (ledger_view, ledger_write) =
            LedgerConfig::new(None, false).load(&piglor_ledger::today_utc())?;
        let app = router_for_addr(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            AppState {
                gateway: served.gateway.clone(),
                ledger_view,
                ledger_write,
            },
        );
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/timelines")
                    .header("content-type", "application/json")
                    .header("idempotency-key", "activation")
                    .header(ACTOR_ENTITY_HEADER, actor.to_string())
                    .body(Body::from(r#"{"name":"subject"}"#))?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::CREATED);
        served.gateway.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn an_installed_store_without_a_local_principal_is_refused() -> TestResult {
        let store = Installed::new(None)?;
        assert!(matches!(
            store.start().await,
            Err(ProfileServeErrorV1::NoLocalPrincipal)
        ));
        Ok(())
    }

    #[test]
    fn the_binary_composes_the_owner_store_only_under_its_unit() -> TestResult {
        let directory = private_directory()?;
        let path = directory.path().join(MAIN).to_string_lossy().into_owned();
        let refused = Command::new(GATEWAY)
            .args([
                "serve",
                "--profile",
                "local",
                "127.0.0.1:0",
                &path,
                "--owner-store",
            ])
            .env("CREDENTIALS_DIRECTORY", directory.path())
            .output()?;
        assert!(!refused.status.success());
        assert!(String::from_utf8(refused.stderr)?
            .contains("credential directory does not match its systemd unit"));
        assert!(!Path::new(&path).exists());
        Ok(())
    }
}
