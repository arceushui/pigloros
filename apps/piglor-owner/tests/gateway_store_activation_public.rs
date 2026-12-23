//! The owner acts on a Timeline the Gateway created: the store is bound and
//! installed through the Gateway's public library seams and without its
//! `test-support` feature, and the Gateway serves it under its lease before the
//! owner opens it.
#![cfg(target_os = "linux")]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::BTreeSet;
    use std::fs::{self, Permissions};
    use std::net::SocketAddr;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use piglor_gateway::local_erasure_composition::LocalErasureServeV1;
    use piglor_gateway::local_principal::provision_local_principal_from_credentials;
    use piglor_gateway::mode_profile::{
        bind_gateway_mode_v1, GatewayModeProfileIdV1, GatewayServeCompositionV1,
    };
    use piglor_gateway::operation::ACTOR_ENTITY_HEADER;
    use piglor_gateway::profile_serve::{
        start_owner_store_gateway, ProfileServeErrorV1, ProfileServeInputsV1, ProfileServedV1,
    };
    use piglor_gateway::startup::{open_recovered_erasure_host, GatewayHostStoreV1};
    use piglor_gateway::store_installation::{install_gateway_store_v1, OwnerStoreInstallationV1};
    use piglor_gateway::{router_for_addr, AppState, LedgerConfig};
    use piglor_owner::command::{Command as OwnerCommand, Request as OwnerRequest};
    use piglor_owner::error::CliError;
    use piglor_owner::linux_env::LinuxEnv;
    use pos_core::EntityId;
    use pos_crypto::key_roles::SigningKeyMaterial;
    use pos_store::owner_store_composition::release_retired_roots_in;
    use pos_store::StoreConfig;
    use tower::ServiceExt as _;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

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

    fn loopback_composition() -> GatewayServeCompositionV1 {
        GatewayServeCompositionV1 {
            tcp_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            owntracks_owner_key: None,
            fork_admission_socket: None,
            ledger_source: None,
            network_grants: BTreeSet::new(),
        }
    }

    /// Create the store and bind its execution mode, as a serve without the
    /// owner store does.
    fn bind_store(path: &str) -> TestResult {
        let mut host = open_recovered_erasure_host(
            StoreConfig::Sqlite {
                path: path.to_owned(),
            },
            GatewayHostStoreV1::Standard,
            LocalErasureServeV1::closed().composition(),
        )?;
        bind_gateway_mode_v1(
            GatewayModeProfileIdV1::Local,
            loopback_composition(),
            &mut host,
        )?;
        Ok(())
    }

    /// An installed store, with `actor` as the Local Principal's actor.
    struct Installed {
        directory: tempfile::TempDir,
        signer: tempfile::TempDir,
        path: String,
    }

    impl Installed {
        fn new(actor: EntityId) -> TestResult<Self> {
            let directory = private_directory()?;
            let path = directory.path().join(MAIN).to_string_lossy().into_owned();
            bind_store(&path)?;
            for name in [MAIN, "store.db-wal", "store.db-shm"] {
                let file = directory.path().join(name);
                if file.exists() {
                    fs::set_permissions(file, Permissions::from_mode(0o600))?;
                }
            }
            let document = format!(
                "principal_id = \"01JC0GATEWAYQ0CA1PR1NC1PA1\"\n\
                 trust_domain = \"local\"\n\
                 actor_entity_ids = [\"{}\"]\n\
                 operations = [\"timeline.create\", \"timeline.events.read\"]\n",
                actor.inner()
            );
            let principal = credential(PRINCIPAL, document.as_bytes())?;
            provision_local_principal_from_credentials(&path, principal.path())?;
            let signer = credential(SIGNER, &[7; 32])?;
            assert_eq!(
                install_gateway_store_v1(&path, &SigningKeyMaterial::from_seed(&[7; 32]))?,
                OwnerStoreInstallationV1::Installed
            );
            Ok(Self {
                directory,
                signer,
                path,
            })
        }

        async fn start(&self) -> Result<ProfileServedV1, ProfileServeErrorV1> {
            start_owner_store_gateway(ProfileServeInputsV1 {
                sqlite_path: &self.path,
                credential_directory: self.signer.path(),
                profile: GatewayModeProfileIdV1::Local,
                composition: loopback_composition(),
            })
            .await
        }
    }

    /// The owner's real Linux environment with no authenticator attached.
    fn owner_without_authenticator(state: &Path) -> LinuxEnv {
        LinuxEnv::new(
            state.join("no-hidraw"),
            state.join("no-dev"),
            state.join("no-tty"),
            Some(state.as_os_str().to_owned()),
            None,
        )
    }

    #[tokio::test]
    async fn the_owner_acts_on_a_timeline_the_gateway_created() -> TestResult {
        let actor = EntityId::new();
        let store = Installed::new(actor)?;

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
        drop(served);
        // The Gateway and the owner are two processes in a deployment; this
        // gives the second one the store the first one released.
        release_retired_roots_in(store.directory.path());

        let state = private_directory()?;
        let mut owner = owner_without_authenticator(state.path());
        let enroll = |subject| OwnerRequest {
            command: OwnerCommand::Enroll,
            subject,
            store: store.path.clone().into(),
            tag: None,
        };
        // A subject with no Timeline is refused before any ceremony.
        assert_eq!(
            piglor_owner::cmd::run(&mut owner, &enroll(EntityId::new())),
            Err(CliError::SubjectUnavailable)
        );
        // The Timeline the Gateway created is the subject's: enrollment gets as
        // far as the security key, which this host does not have.
        assert_eq!(
            piglor_owner::cmd::run(&mut owner, &enroll(actor)),
            Err(CliError::AuthenticatorUnavailable)
        );
        Ok(())
    }
}
