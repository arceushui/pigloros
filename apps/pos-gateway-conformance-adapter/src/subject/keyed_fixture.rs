//! The host of the `authorized-keyed` composition (requirements section 3).
//!
//! It is set up in an operator's order: the Local Principal, the world bodies, Local erasure,
//! resident keys, then the Principal again, which records its consent under a person key. It
//! serves over fixture execution profiles with an export key and the Fork worker running. Every key file, status
//! file and trust state is in the sub-case's own directory, never in the host's own places.

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use piglor_gateway::counterfactual_service::{
    rebuild_counterfactual_state, CounterfactualWorkerTaskV1,
};
use piglor_gateway::export_signer::{serve_export_signer, ExportSignerV1};
use piglor_gateway::local_erasure_composition::{
    LocalErasureDriverTaskV1, LocalErasureServeInputsV1, LocalErasureServeV1, LocalErasureStartV1,
};
use piglor_gateway::local_erasure_provision::LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME;
use piglor_gateway::local_principal::{ProvisionOutcomeV1, LOCAL_PRINCIPAL_CREDENTIAL_NAME};
use piglor_gateway::mode_profile::{GatewayModeBindingV1, GatewayModeProfileIdV1};
use piglor_gateway::resident_keys::{ResidentHostV1, ResidentStoppedCommandV1};
use piglor_gateway::test_composition::profiles::{provision_test_profiles, TestProfiles};
use piglor_gateway::test_composition::{
    local_gateway_with_test_profiles, provision_local_principal_for_test, resident_paths_in,
    serve_with_test_resident_keys,
};
use piglor_gateway::world_bodies::provision_world_bodies_on_host;
use piglor_gateway::{Gateway, GatewayOperationV1};
use pos_conformance::DeploymentScopeV1;
use pos_core::WallTime;
use pos_local_erasure_loader::deployment_trust::RELEASE_TRUST_CREDENTIAL_NAME;
use pos_local_erasure_loader::{
    GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME, LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME,
    LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME, RESIDENT_KEYS_CREDENTIAL_NAME,
};
use pos_runtime::{ErasureCoordinatorCompositionV1, ErasureExecutionHostV1};
use tokio::runtime::Runtime;
use ulid::Ulid;

use super::erasure_fixture::{
    credential_directory, deployment, signed_bundle, DeploymentV1, SIGNER_SEED,
};
use super::execute::{bind_mode, store_host, ScratchStore};
use super::{ACTOR_ENTITY_ID, BODY_ENTITY_ID, GOVERNANCE_RECORD_ID};

/// The key under which the fixture key file is written.
const FILE_KEY: [u8; 32] = [0x77; 32];
/// The seed of the key that signs the consent grant.
const GRANT_SIGNER_SEED: [u8; 32] = [0x66; 32];

/// The operations of the fixture Local Principal: those of the web client, the Fork's and the
/// Replay's.
const OPERATIONS: [GatewayOperationV1; 27] = [
    GatewayOperationV1::READ_SESSION,
    GatewayOperationV1::CREATE_SCENARIO_ROOM,
    GatewayOperationV1::DERIVE_SCENARIO_ROOM,
    GatewayOperationV1::READ_SCENARIO_ROOM,
    GatewayOperationV1::CREATE_PREFERENCE,
    GatewayOperationV1::READ_PREFERENCE,
    GatewayOperationV1::CREATE_OPTION_SPEC,
    GatewayOperationV1::READ_OPTION_SPEC,
    GatewayOperationV1::CREATE_DECISION_PREVIEW,
    GatewayOperationV1::READ_DECISION_PREVIEW,
    GatewayOperationV1::SUBMIT_WORLD_ACTION,
    GatewayOperationV1::READ_EVENTS,
    GatewayOperationV1::READ_PROJECTION,
    GatewayOperationV1::CREATE_FORK,
    GatewayOperationV1::READ_FORK,
    GatewayOperationV1::CREATE_ENSEMBLE,
    GatewayOperationV1::READ_ENSEMBLE,
    GatewayOperationV1::READ_ENSEMBLE_RESULT,
    GatewayOperationV1::READ_PREVIEW_EVIDENCE,
    GatewayOperationV1::CREATE_EXPORT,
    GatewayOperationV1::READ_EXPORT,
    GatewayOperationV1::READ_EXPORT_MEMBER,
    GatewayOperationV1::REVOKE_CONSENT,
    GatewayOperationV1::REQUEST_ERASURE,
    GatewayOperationV1::READ_ERASURE,
    GatewayOperationV1::CREATE_REPLAY,
    GatewayOperationV1::READ_REPLAY,
];

/// The data categories of the Principal's one consent, which permits Forks and export.
const CATEGORIES: [&str; 8] = [
    "decision-preview",
    "ensemble",
    "export",
    "fork",
    "option-spec",
    "preference",
    "scenario-room",
    "scenario-room.revision",
];

/// The tasks that run beside a keyed Gateway.
pub(super) struct Workers {
    counterfactual: CounterfactualWorkerTaskV1,
    erasure: LocalErasureDriverTaskV1,
}

impl Workers {
    /// Stop the Fork worker, then the erasure driver, before the Gateway shuts down.
    pub(super) async fn stop(self) {
        self.counterfactual.stop().await;
        self.erasure.stop().await;
    }
}

/// A keyed Gateway, the files it serves and the runtime its workers run on.
pub(super) struct KeyedGatewayV1 {
    pub(super) gateway: Gateway,
    pub(super) store: ScratchStore,
    pub(super) workers: Workers,
    pub(super) runtime: Runtime,
}

/// What a serving host loads for Local erasure.
struct ErasureFilesV1 {
    deployment: DeploymentV1,
    bundle: Vec<u8>,
    signature: Vec<u8>,
}

/// A new host of the composition, set up and serving.
pub(super) fn keyed_gateway() -> Option<KeyedGatewayV1> {
    let store = ScratchStore::new();
    private_directory(store.directory())
        .and_then(|root| provision(&store, &root).map(|files| (root, files)))
        .and_then(|(root, files)| serve(&store, &root, &files))
        .map(|(gateway, workers, runtime)| KeyedGatewayV1 {
            gateway,
            store,
            workers,
            runtime,
        })
}

/// Create `path` for its owner alone.
fn private_directory(path: PathBuf) -> Option<PathBuf> {
    std::fs::create_dir(&path)
        .and_then(|()| std::fs::set_permissions(&path, Permissions::from_mode(0o700)))
        .ok()
        .map(|()| path)
}

/// A protected credential directory under `root`, named `name`, holding `credentials`.
fn credentials_in(root: &Path, name: &str, credentials: &[(&str, &[u8])]) -> Option<PathBuf> {
    private_directory(root.join(name))
        .and_then(|directory| credential_directory(&directory, credentials))
}

/// The Local Principal document.
fn principal_document() -> String {
    let principal = Ulid::from_bytes([1; 16]);
    let operations = OPERATIONS.map(|operation| format!("\"{}\"", operation.name()));
    let categories = CATEGORIES.map(|category| format!("\"{category}\""));
    format!(
        "principal_id = \"{principal}\"\n\
         trust_domain = \"gateway.fixture\"\n\
         actor_entity_ids = [\"{ACTOR_ENTITY_ID}\"]\n\
         operations = [{}]\n\
         governance_record_id = \"{GOVERNANCE_RECORD_ID}\"\n\
         [consent]\n\
         subject_entity_id = \"{ACTOR_ENTITY_ID}\"\n\
         grantee_entity_id = \"{ACTOR_ENTITY_ID}\"\n\
         [[consent.grants]]\n\
         purpose = \"operation\"\n\
         data_categories = [{}]\n\
         export_permitted = true\n\
         fork_permitted = true\n",
        operations.join(", "),
        categories.join(", "),
    )
}

/// Set the host of `store` up with its files under `root`.
fn provision(store: &ScratchStore, root: &Path) -> Option<ErasureFilesV1> {
    let path = store.path_text();
    let document = principal_document();
    let principal = (LOCAL_PRINCIPAL_CREDENTIAL_NAME, document.as_bytes());
    let file_key = (RESIDENT_KEYS_CREDENTIAL_NAME, FILE_KEY.as_slice());
    let closed = ErasureCoordinatorCompositionV1::closed();
    let bodies = format!("schema_version = 1\nbodies = [\"{BODY_ENTITY_ID}\"]\n");
    private_directory(root.join("resident"))
        .zip(private_directory(root.join("trust")))
        .and_then(|(resident, trust)| {
            deployment(&trust).map(|deployment| (resident, trust, deployment))
        })
        .filter(|_| {
            store_host(store, &closed)
                .and_then(|mut host| {
                    bind_mode(&mut host, GatewayModeProfileIdV1::Local, None).map(drop)
                })
                .is_some()
        })
        .filter(|(resident, _, deployment)| {
            credentials_in(root, "principal", &[principal]).is_some_and(|credentials| {
                provision_local_principal_for_test(
                    &path,
                    (&credentials, &deployment.state, resident),
                )
                .is_ok_and(|outcome| outcome == ProvisionOutcomeV1::ConsentsWaiting)
            })
        })
        .filter(|_| {
            store_host(store, &closed)
                .and_then(|mut host| provision_world_bodies_on_host(&mut host, &bodies).ok())
                .is_some()
        })
        .and_then(|(resident, trust, deployment)| {
            signed_bundle(&path, &trust, &deployment, 0).map(|(bundle, signature)| {
                let files = ErasureFilesV1 {
                    deployment,
                    bundle,
                    signature,
                };
                (resident, files)
            })
        })
        .filter(|(resident, _)| {
            credentials_in(root, "switch-on", &[file_key])
                .is_some_and(|credentials| switch_on(&path, &credentials, resident))
        })
        .filter(|(resident, files)| {
            let release = files.deployment.credential();
            credentials_in(
                root,
                "consents",
                &[
                    principal,
                    (LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, &files.bundle),
                    (
                        LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
                        &files.signature,
                    ),
                    (RELEASE_TRUST_CREDENTIAL_NAME, release.as_bytes()),
                    (
                        GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME,
                        &GRANT_SIGNER_SEED,
                    ),
                    file_key,
                ],
            )
            .is_some_and(|credentials| {
                provision_local_principal_for_test(
                    &path,
                    (&credentials, &files.deployment.state, resident),
                )
                .is_ok_and(|outcome| outcome == ProvisionOutcomeV1::Done)
            })
        })
        .map(|(_, files)| files)
}

/// `resident-keys switch-on` under the file key of `credentials`, with the key file in
/// `resident`.
fn switch_on(path: &str, credentials: &Path, resident: &Path) -> bool {
    let arguments = ["switch-on".to_owned(), path.to_owned()];
    let places = resident_paths_in(resident);
    ResidentStoppedCommandV1::parse(&arguments)
        .and_then(|command| {
            command.execute(
                &ResidentHostV1 {
                    credential_directory: credentials,
                    state_directory: &places.state_directory,
                    status_file: &places.status_file,
                    binding_note: &places.binding_note,
                },
                WallTime::now(),
            )
        })
        .is_ok_and(|outcome| outcome.exit_code == 0)
}

/// The Gateway as `serve --require-local-erasure` composes it over the host that
/// [`provision`] set up, on the fixture execution profiles.
fn serve(
    store: &ScratchStore,
    root: &Path,
    files: &ErasureFilesV1,
) -> Option<(Gateway, Workers, Runtime)> {
    let release = files.deployment.credential();
    let path = store.path_text();
    credentials_in(
        root,
        "serve",
        &[
            (LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME, &files.bundle),
            (
                LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
                &files.signature,
            ),
            (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, &SIGNER_SEED),
            (RELEASE_TRUST_CREDENTIAL_NAME, release.as_bytes()),
            (RESIDENT_KEYS_CREDENTIAL_NAME, &FILE_KEY),
        ],
    )
    .and_then(|credentials| {
        LocalErasureServeV1::for_serve(Some(LocalErasureServeInputsV1 {
            sqlite_path: &path,
            credential_directory: &credentials,
            trust_state: &files.deployment.state,
            with_fork_authority: false,
        }))
        .ok()
    })
    .map(|serve| serve_with_test_resident_keys(serve, &root.join("resident")))
    .and_then(|serve| held_host(store, serve))
    .and_then(|(mut host, binding, started)| {
        // With no credential directory the export key is made in memory and registered.
        serve_export_signer(&mut host, true, None)
            .ok()
            .map(|signer| (host, binding, started, signer))
    })
    .and_then(|(host, binding, started, signer)| {
        private_directory(root.join("profiles"))
            .and_then(|directory| {
                provision_test_profiles(&directory, DeploymentScopeV1::Local, None)
            })
            .and_then(|profiles| start(host, &binding, profiles, (started, signer)))
    })
}

/// The recovered, bound host of `store`, holding its resident keys and swept once.
fn held_host(
    store: &ScratchStore,
    serve: LocalErasureServeV1,
) -> Option<(
    ErasureExecutionHostV1,
    GatewayModeBindingV1,
    LocalErasureStartV1,
)> {
    store_host(store, serve.composition()).and_then(|mut host| {
        bind_mode(&mut host, GatewayModeProfileIdV1::Local, None).and_then(|binding| {
            serve.hold_resident_keys(&mut host).ok().map(|serve| {
                let started = serve.start(&mut host);
                (host, binding, started)
            })
        })
    })
}

/// The Gateway over `host` and `profiles`, with the erasure driver and the Fork worker on a
/// runtime of their own.
fn start(
    host: ErasureExecutionHostV1,
    binding: &GatewayModeBindingV1,
    profiles: TestProfiles,
    (started, signer): (LocalErasureStartV1, Option<ExportSignerV1>),
) -> Option<(Gateway, Workers, Runtime)> {
    // The host table is one thread's own, and the worker builds each Fork's registry on the
    // runtime's threads.
    profiles.install_live();
    let profiles = Arc::new(profiles);
    let on_threads = Arc::clone(&profiles);
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .on_thread_start(move || on_threads.install_live())
        .build()
        .ok()
        .and_then(|runtime| {
            let served = {
                let _context = runtime.enter();
                let installed = (profiles.table.as_slice(), profiles.trust_state.as_path());
                local_gateway_with_test_profiles(host, binding, installed)
                    .ok()
                    .map(|gateway| gateway.with_export_signer(signer))
                    .and_then(|gateway| {
                        runtime
                            .block_on(rebuild_counterfactual_state(&gateway, &started, binding))
                            .ok()
                            .map(|rebuilt| {
                                let erasure = LocalErasureDriverTaskV1::spawn(&gateway, started);
                                let counterfactual = rebuilt.spawn(&erasure);
                                let workers = Workers {
                                    counterfactual,
                                    erasure,
                                };
                                (gateway, workers)
                            })
                    })
            };
            served.map(|(gateway, workers)| (gateway, workers, runtime))
        })
}
