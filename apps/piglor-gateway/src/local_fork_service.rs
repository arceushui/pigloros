use std::{
    fs,
    future::Future,
    io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use piglor_ledger::LedgerView;
use pos_core::{EntityId, ForkAdmissionHostRecordV1};
use pos_runtime::ErasureExecutionHostV1;
use pos_store::factual_segment_plan::SegmentRolloverV1;
use pos_store::{
    sqlite::SqliteStore, ForkAdmissionAuthoritySessionV1, ForkEventAuthorityErrorV1,
    ForkEventPermitIssuerV1, StoreConfig,
};

use crate::resident_keys::served_credential_name;
use crate::{
    executor::ForkAdmissionSlotV1,
    export_signer::{serve_export_signer, served_export_signer_name, ExportSignerV1},
    launch_composition::PositiveRegistrationV1,
    local_erasure_composition::{
        LocalErasureDriverTaskV1, LocalErasureServeInputsV1, LocalErasureServeV1,
        LocalErasureStartV1, LOCAL_ERASURE_SERVE_CREDENTIAL_NAMES,
    },
    local_fork_authentication::{
        LocalForkAuthenticationCredentialsV1, LocalForkAuthenticationErrorV1,
    },
    local_fork_classifier_profile::ForkClassifierProfileV1,
    local_fork_coordinator::{
        open_fork_admission_session, reconcile_startup, LocalForkAdmissionCoordinatorV1,
    },
    local_fork_listener::bind_pathname_listener,
    mode_profile::{
        attach_offline_writer_v1, bind_gateway_mode_v1, GatewayModeBindingV1,
        GatewayModeProfileIdV1, GatewayModeStoreLockV1, GatewayServeCompositionV1,
    },
    receipt_maintenance::{hold_action_admission, spawn_receipt_maintenance},
    router_for_addr,
    startup::{
        announce_listening, bind_with_counterfactual_rebuild, bound_router,
        open_recovered_erasure_host, shutdown_or_stale, stale_binding_exit,
        stop_after_bind_failure, GatewayHostStoreV1,
    },
    telemetry::start_sinks,
    world_bodies::recorded_world_bodies,
    AppState, Gateway, LedgerConfig, LedgerWriteMode, OwnTracksOwnerKey,
};

type ServeError = Box<dyn std::error::Error + Send + Sync>;

/// The managed credentials of one local Fork-admission deployment (FACR1,
/// FAHK1 and the FCP1 classifier profile), decoded before the database opens.
struct LocalForkAdmissionCredentialsV1 {
    credentials: LocalForkAuthenticationCredentialsV1,
    profile: ForkClassifierProfileV1,
}

/// Load and validate the managed credentials in the systemd credential
/// directory.
fn load_local_fork_admission_credentials(
    credential_directory: &Path,
    alongside: &[&str],
) -> io::Result<LocalForkAdmissionCredentialsV1> {
    managed_credentials(credential_directory, alongside).map(|(credentials, profile)| {
        LocalForkAdmissionCredentialsV1 {
            credentials,
            profile,
        }
    })
}

/// One local Fork-admission deployment ready to serve: the recovered erasure
/// host of its store, already bound to its execution mode, the decoded
/// managed credentials, and its started erasure authority.
struct LocalForkAdmissionStartV1 {
    host: ErasureExecutionHostV1,
    credentials: LocalForkAdmissionCredentialsV1,
    erasure: LocalErasureStartV1,
    registration: PositiveRegistrationV1,
    export_signer: Option<ExportSignerV1>,
}

/// One managed local Fork-admission deployment of `serve`.
///
/// The TCP and Unix socket listeners bind only addresses accepted by the
/// startup predicates.
pub struct ManagedLocalForkAdmissionV1<'a> {
    /// The one `SQLite` database the HTTP Gateway and the listener share.
    pub sqlite_path: &'a str,
    /// The validated systemd credential directory.
    pub credential_directory: &'a Path,
    /// The requested execution-mode profile.
    pub profile: GatewayModeProfileIdV1,
    /// The composition the startup predicates already accepted, with the
    /// TCP bind and the Fork-admission socket.
    pub composition: GatewayServeCompositionV1,
    /// The `OwnTracks` owner key, when the deployment composes ingress.
    pub owntracks_owner_key: Option<&'a OwnTracksOwnerKey>,
    /// The curated ledger source.
    pub ledger: LedgerConfig,
    /// The deployment trust state store of `--require-local-erasure`, whose
    /// credentials share the validated directory; `None` composes the
    /// closed erasure authority.
    pub local_erasure_trust_state: Option<&'a Path>,
    /// Whether the launch composition may register.
    pub registration: PositiveRegistrationV1,
    /// The directory that the resident keys' copy goes to, if one is named.
    pub resident_second_place: Option<&'a Path>,
    /// Refuse to serve without the export signing key of the credential directory.
    pub require_export_signer: bool,
    /// Whether a full dependency segment is closed by the next Tick.
    pub segment_rollover: SegmentRolloverV1,
}

/// Read the managed Fork-admission credentials and select the erasure
/// composition. Load Local erasure credentials and select the Local authority
/// when `--require-local-erasure` is configured; otherwise select the closed
/// authority.
fn managed_credentials_and_erasure(
    deployment: &ManagedLocalForkAdmissionV1<'_>,
) -> Result<(LocalForkAdmissionCredentialsV1, LocalErasureServeV1), ServeError> {
    let alongside: &[&str] = if deployment.local_erasure_trust_state.is_some() {
        &LOCAL_ERASURE_SERVE_CREDENTIAL_NAMES
    } else {
        &[]
    };
    let alongside: Vec<&str> = alongside
        .iter()
        .copied()
        .chain(served_credential_name(deployment.credential_directory))
        .chain(served_export_signer_name(deployment.credential_directory))
        .collect();
    let credentials =
        load_local_fork_admission_credentials(deployment.credential_directory, &alongside)?;
    let erasure =
        LocalErasureServeV1::for_serve(deployment.local_erasure_trust_state.map(|trust_state| {
            LocalErasureServeInputsV1 {
                sqlite_path: deployment.sqlite_path,
                credential_directory: deployment.credential_directory,
                trust_state,
                with_fork_authority: true,
            }
        }))?
        .naming_second_place(deployment.resident_second_place);
    Ok((credentials, erasure))
}

/// Open and recover the one erasure host of the managed serve, with
/// `erasure`'s composition and the deployment's segment rollover.
fn open_managed_host(
    deployment: &ManagedLocalForkAdmissionV1<'_>,
    erasure: &LocalErasureServeV1,
) -> Result<ErasureExecutionHostV1, ServeError> {
    let store = if deployment.owntracks_owner_key.is_some() {
        GatewayHostStoreV1::OwnTracks
    } else {
        GatewayHostStoreV1::Standard
    };
    open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: deployment.sqlite_path.to_owned(),
        },
        store,
        &erasure
            .composition()
            .clone()
            .with_segment_rollover(deployment.segment_rollover),
    )
    .map_err(ServeError::from)
}

/// Serve a managed local Fork-admission deployment.
///
/// Decode managed credentials before the database opens, compose the erasure
/// authority (Local with `--require-local-erasure`, otherwise closed), recover
/// the host with it and bind it to its execution mode, run the Local startup
/// sweep, load the ledger, then serve.
///
/// # Errors
/// Returns the first credential, erasure composition, store, binding,
/// ledger or serve error.
pub async fn serve_managed_local_fork_admission(
    deployment: ManagedLocalForkAdmissionV1<'_>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), ServeError> {
    let (credentials, erasure) = managed_credentials_and_erasure(&deployment)?;
    let mut host = open_managed_host(&deployment, &erasure)?;
    let mode = bind_gateway_mode_v1(deployment.profile, deployment.composition, &mut host)?;
    let (erasure, export_signer, ledger) = erasure
        .hold_resident_keys(&mut host)
        .map_err(ServeError::from)
        .map(|erasure| erasure.start(&mut host))
        .and_then(|erasure| {
            deployment
                .ledger
                .load(&piglor_ledger::today_utc())
                .map(|ledger| (erasure, ledger))
                .map_err(ServeError::from)
        })
        .and_then(|(erasure, ledger)| {
            let required = deployment
                .require_export_signer
                .then_some(deployment.credential_directory);
            serve_export_signer(&mut host, false, required)
                .map(|export_signer| (erasure, export_signer, ledger))
                .map_err(ServeError::from)
        })?;
    serve_local_fork_admission(
        LocalForkAdmissionStartV1 {
            host,
            credentials,
            erasure,
            registration: deployment.registration,
            export_signer,
        },
        &mode,
        deployment.owntracks_owner_key,
        shutdown,
        ledger,
    )
    .await
}

/// Running local Fork-admission listener owned by the Gateway process.
///
/// The type exposes lifecycle only; its credential, session, journal, and
/// protocol values remain private to this crate.
pub(super) struct LocalForkAdmissionListenerV1 {
    stopping: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    socket_path: Option<PathBuf>,
}

/// How long graceful shutdown waits for the listener worker before unlinking
/// its socket.
const LISTENER_STOP_DEADLINE: Duration = Duration::from_secs(30);

impl LocalForkAdmissionListenerV1 {
    /// Stop accepting new local admission requests, join the worker, and
    /// unlink the socket pathname this listener bound.
    ///
    /// An in-flight request finishes its remaining commands first, because
    /// the executor is still open, and a started executor command is awaited
    /// to completion. Only this join is bounded: it runs on a detached joiner
    /// thread, so a wedged worker cannot hang process
    /// shutdown; after `LISTENER_STOP_DEADLINE` the socket is unlinked anyway
    /// and the stop reports `TimedOut`.
    pub(super) async fn stop(self) -> io::Result<()> {
        self.stop_within(LISTENER_STOP_DEADLINE).await
    }

    async fn stop_within(mut self, deadline: Duration) -> io::Result<()> {
        self.stopping.store(true, Ordering::Release);
        let worker = self.worker.take();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        // The joiner is detached on purpose: if the worker is wedged past the
        // deadline, the joiner stays blocked on it until process exit rather
        // than holding up shutdown. A late send to the dropped receiver is
        // ignored.
        drop(thread::spawn(move || {
            drop(sender.send(join_listener_worker(worker)));
        }));
        let joined = tokio::time::timeout(deadline, receiver)
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Fork-admission listener did not stop",
                )
            })
            .and_then(|received| received.map_err(io::Error::other).flatten());
        let unlinked = self.socket_path.take().map_or(Ok(()), fs::remove_file);
        joined.and(unlinked)
    }
}

fn join_listener_worker(worker: Option<JoinHandle<()>>) -> io::Result<()> {
    worker.map_or(Ok(()), |worker| {
        worker
            .join()
            .map_err(|_| io::Error::other("Fork-admission listener worker panicked"))
    })
}

impl Drop for LocalForkAdmissionListenerV1 {
    /// Never blocks: a listener dropped without `stop` (a cancelled
    /// serve future or an unwinding panic) signals stop, detaches a worker
    /// that is still running (it exits after its in-flight request), and
    /// removes the pathname at most once. After `stop` both are already gone.
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        drop(self.worker.take());
        drop(self.socket_path.take().map(fs::remove_file));
    }
}

/// Provision the empty `SQLite` store with the host credentials in one protected
/// systemd credential directory.
///
/// # Errors
/// Returns an error when the credentials are unavailable or invalid, or when
/// the store cannot be opened or provisioned.
///
/// As an offline writer, it holds the store's shared mode lock and attaches
/// the store's execution-mode binding before writing. It refuses an unbound
/// store and a store held by `migrate-mode`.
pub fn provision_local_fork_admission_authority(
    sqlite_path: &str,
    credential_directory: &Path,
) -> io::Result<()> {
    let credentials = credentials(credential_directory)?;
    provision_bound_store(sqlite_path, &credentials)
}

/// Provision as an offline writer: under the shared mode lock, on a store
/// whose binding the adapter attached.
fn provision_bound_store(
    sqlite_path: &str,
    credentials: &LocalForkAuthenticationCredentialsV1,
) -> io::Result<()> {
    GatewayModeStoreLockV1::shared(sqlite_path)
        .map_err(io::Error::other)
        .and_then(|lock| {
            let provisioned = SqliteStore::open(sqlite_path)
                .map_err(io::Error::other)
                .and_then(|mut store| {
                    attach_offline_writer_v1(&mut store)
                        .map_err(io::Error::other)
                        .and_then(|_| provision_with_credentials(&mut store, credentials))
                });
            drop(lock);
            provisioned
        })
}

fn provision_with_credentials(
    store: &mut SqliteStore,
    credentials: &LocalForkAuthenticationCredentialsV1,
) -> io::Result<()> {
    credentials
        .provision_authority(store)
        .map(|_| ())
        .map_err(io::Error::other)
}

/// Serve the HTTP Gateway and the local Fork-admission listener over the one
/// erasure host of the deployment's store.
///
/// Startup fails closed in this order, and no listener binds before its
/// last step: the caller decodes the three managed credentials (FACR1, FAHK1,
/// and the FCP1 classifier profile) with
/// [`load_local_fork_admission_credentials`] before the database opens, then
/// recovers the host with its erasure composition and binds it to its
/// execution mode with [`crate::mode_profile::bind_gateway_mode_v1`]; this
/// function runs the read-only FCP1 preflight and then the FAO1
/// open proof on the host's own adapter, reconciles the journal there, moves
/// the host and the Fork-admission slot, which alone holds the session's
/// permit issuer and the profile, into one `StoreExecutor`, binds TCP,
/// rebuilds the counterfactual state and, last, binds the Unix pathname
/// socket. Fork admission therefore never runs unbound or over a partial
/// counterfactual set. Shutdown stops TCP, then the counterfactual worker,
/// then the listener, then drains the executor; a stale-binding refusal stops
/// it the same way and the call then fails.
///
/// # Errors
/// Returns the first startup, serve, listener, executor shutdown or stale
/// binding error.
async fn serve_local_fork_admission(
    start: LocalForkAdmissionStartV1,
    mode: &GatewayModeBindingV1,
    owntracks_owner_key: Option<&OwnTracksOwnerKey>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    ledger: (LedgerView, LedgerWriteMode),
) -> Result<(), ServeError> {
    let started = open_signing(
        start.host,
        (start.credentials.credentials, start.credentials.profile),
        owntracks_owner_key,
        mode,
        (start.registration, start.export_signer),
    )?;
    serve_started(started, mode, shutdown, ledger, start.erasure).await
}

/// [`open_with_credentials`] with the mode's release profiles and the export
/// key of this serve, if it has one.
fn open_signing(
    host: ErasureExecutionHostV1,
    managed: (
        LocalForkAuthenticationCredentialsV1,
        ForkClassifierProfileV1,
    ),
    owntracks_owner_key: Option<&OwnTracksOwnerKey>,
    mode: &GatewayModeBindingV1,
    (registration, signer): (PositiveRegistrationV1, Option<ExportSignerV1>),
) -> io::Result<(Gateway, LocalForkAdmissionCoordinatorV1)> {
    let install = |gateway: Gateway| {
        gateway
            .with_release_profiles(mode)
            .with_export_signer(signer)
    };
    open_with_credentials(
        host,
        managed,
        owntracks_owner_key,
        mode,
        (registration, install),
    )
}

/// The world bodies the launch composition is configured with; only an
/// allowed registration reads the record.
fn launch_bodies(
    host: &mut ErasureExecutionHostV1,
    registration: PositiveRegistrationV1,
) -> io::Result<Vec<EntityId>> {
    match registration {
        PositiveRegistrationV1::Refused => Ok(Vec::new()),
        PositiveRegistrationV1::Allowed => recorded_world_bodies(host),
    }
}

/// Preflight the FCP1 profile and open the Fork-admission session on the
/// recovered host's adapter, reconcile the journal there, and move the host
/// with its Fork-admission slot into the Gateway's `StoreExecutor`.
fn open_with_credentials(
    mut host: ErasureExecutionHostV1,
    (credentials, profile): (
        LocalForkAuthenticationCredentialsV1,
        ForkClassifierProfileV1,
    ),
    owntracks_owner_key: Option<&OwnTracksOwnerKey>,
    mode: &GatewayModeBindingV1,
    (registration, install): (PositiveRegistrationV1, impl FnOnce(Gateway) -> Gateway),
) -> io::Result<(Gateway, LocalForkAdmissionCoordinatorV1)> {
    let (session, issuer, record) = open_profiled_session(&mut host, &credentials, &profile)?;
    let tuples = host.reconcile_fork_delivery_journal(&session);
    let bodies = reconcile_startup(
        &credentials,
        (record, session.identity()),
        tuples,
        |tuple, proof| host.reconcile_fork_delivery_startup(&session, tuple, proof),
    )
    .map_err(io::Error::other)
    .and_then(|()| launch_bodies(&mut host, registration))?;
    let session_identity = session.identity();
    let gate = host.containment_gate();
    let slot = ForkAdmissionSlotV1::new(
        session,
        issuer,
        credentials.policy().clone(),
        profile.into_sources(),
    );
    let (gateway, submitter) = crate::local_principal::load_host_local_principal(&mut host, mode)
        .and_then(|authorization| {
        Gateway::new_with_fork_admission_erasure_host(
            host,
            owntracks_owner_key,
            slot,
            authorization,
        )
        .map_err(io::Error::other)
    })?;
    let profile_id = mode.registration_profile_id();
    let gateway = install(gateway).with_launch_composition(registration, &bodies, profile_id, gate);
    let coordinator = LocalForkAdmissionCoordinatorV1::new(
        credentials,
        record,
        session_identity,
        Box::new(submitter),
        mode.stale_signal(),
        gateway.host_timelines(),
        gateway.counterfactual_timelines(),
    )
    .gated_by(gateway.repeat_gate());
    Ok((gateway, coordinator))
}

/// Run the read-only FCP1 preflight on the host adapter before the FAO1 open
/// proof, then take the new session's permit issuer for the executor slot.
fn open_profiled_session(
    host: &mut ErasureExecutionHostV1,
    credentials: &LocalForkAuthenticationCredentialsV1,
    profile: &ForkClassifierProfileV1,
) -> io::Result<(
    ForkAdmissionAuthoritySessionV1,
    ForkEventPermitIssuerV1,
    ForkAdmissionHostRecordV1,
)> {
    host.preflight_fork_classifier_profile(profile.sources())
        .map_err(preflight_error)
        .and_then(|()| open_fork_admission_session(host, credentials))
        .and_then(|(mut session, record)| {
            session
                .take_event_permit_issuer()
                .map(|issuer| (session, issuer, record))
                .ok_or(LocalForkAuthenticationErrorV1::CredentialUnavailable)
        })
        .map_err(io::Error::other)
}

/// Map a read-only FCP1 preflight failure to the activation outcome.
///
/// Only an indeterminate storage read is retryable; every other outcome means
/// the durable FCS1 rows disagree with the profile, so the profile is invalid.
const fn preflight_error(error: ForkEventAuthorityErrorV1) -> LocalForkAuthenticationErrorV1 {
    match error {
        ForkEventAuthorityErrorV1::StorageIndeterminate => {
            LocalForkAuthenticationErrorV1::CredentialUnavailable
        }
        _ => LocalForkAuthenticationErrorV1::CredentialInvalid,
    }
}

async fn serve_started(
    (gateway, coordinator): (Gateway, LocalForkAdmissionCoordinatorV1),
    mode: &GatewayModeBindingV1,
    shutdown: impl Future<Output = ()> + Send + 'static,
    (ledger_view, ledger_write): (LedgerView, LedgerWriteMode),
    erasure: LocalErasureStartV1,
) -> Result<(), ServeError> {
    let addr = mode.tcp_addr();
    let held = hold_action_admission(&gateway);
    let app = bound_router(
        router_for_addr(
            addr,
            AppState {
                gateway: gateway.clone(),
                ledger_view,
                ledger_write,
            },
            mode.listed_hosts(),
        ),
        mode,
    );
    // The counterfactual rebuild ends before either listener serves.
    let bound = bind_with_counterfactual_rebuild(&gateway, &erasure, mode).await;
    let (tcp, rebuilt) = match bound {
        Ok(started) => started,
        Err(error) => return stop_after_bind_failure(&gateway, error).await,
    };
    let socket_path = mode
        .fork_admission_socket()
        .ok_or_else(|| io::Error::other("the bound composition has no Fork-admission socket"));
    let sinks = start_sinks(&gateway);
    // The driver binds what the repeat gate reads, so it starts before the
    // counterfactual worker and the listener.
    let driver = LocalErasureDriverTaskV1::spawn(&gateway, erasure);
    let worker = rebuilt.spawn(&driver);
    let listener = match socket_path.and_then(|path| start_listener(coordinator, path)) {
        Ok(listener) => listener,
        Err(error) => {
            worker.stop().await;
            driver.stop().await;
            return stop_after_bind_failure(&gateway, error).await;
        }
    };
    let maintenance = spawn_receipt_maintenance(&gateway, held);
    announce_listening(tcp.local_addr().unwrap_or(addr));
    let serve_result = axum::serve(tcp, app)
        .with_graceful_shutdown(shutdown_or_stale(shutdown, mode))
        .await;
    worker.stop().await;
    driver.stop().await;
    maintenance.stop().await;
    let stop_result = listener.stop().await;
    let shutdown_result = gateway.shutdown().await;
    drop(sinks);
    listening_end(serve_result, stop_result, shutdown_result)
        .and_then(|()| stale_binding_exit(mode).map_err(ServeError::from))
}

/// The end of a serve that listened: the first failure, named by a fixed text
/// and never by the text of its error.
fn listening_end<S, L, D>(
    serve_result: Result<(), S>,
    listener_result: Result<(), L>,
    shutdown_result: Result<(), D>,
) -> Result<(), ServeError> {
    let served = serve_result.map_err(|_| "serve-failed");
    let listened = listener_result.map_err(|_| "fork-listener-failed");
    let stopped = shutdown_result.map_err(|_| "shutdown-failed");
    served.and(listened).and(stopped).map_err(Into::into)
}

/// Bind the Unix pathname socket last and spawn the listener thread.
fn start_listener(
    mut coordinator: LocalForkAdmissionCoordinatorV1,
    socket_path: &Path,
) -> io::Result<LocalForkAdmissionListenerV1> {
    let listener = bind_pathname_listener(socket_path)
        .and_then(|listener| listener.set_nonblocking(true).map(|()| listener))?;
    let stopping = Arc::new(AtomicBool::new(false));
    let worker_stopping = Arc::clone(&stopping);
    thread::Builder::new()
        .name("piglor-fork-admission".to_owned())
        .spawn(move || {
            while !worker_stopping.load(Ordering::Acquire) {
                // An idle listener (WouldBlock) and a disconnected peer both
                // back off briefly; neither can stop future local admissions.
                if coordinator.serve_one(&listener).is_err() {
                    thread::sleep(Duration::from_millis(10));
                }
            }
        })
        .map_err(io::Error::other)
        .map(|worker| LocalForkAdmissionListenerV1 {
            stopping,
            worker: Some(worker),
            socket_path: Some(socket_path.to_path_buf()),
        })
}

fn credentials(directory: &Path) -> io::Result<LocalForkAuthenticationCredentialsV1> {
    LocalForkAuthenticationCredentialsV1::load(directory, rustix::process::geteuid().as_raw())
        .map_err(io::Error::other)
}

/// Load the Fork-admission credentials together with any caller-supplied
/// managed credentials.
fn managed_credentials(
    directory: &Path,
    alongside: &[&str],
) -> io::Result<(
    LocalForkAuthenticationCredentialsV1,
    ForkClassifierProfileV1,
)> {
    LocalForkAuthenticationCredentialsV1::load_managed(
        directory,
        rustix::process::geteuid().as_raw(),
        alongside,
    )
    .map_err(io::Error::other)
}

// Public, like `local_erasure_composition::tests`, so its crate-only
// managed-mode seams satisfy `clippy::redundant_pub_crate`.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests {
    use super::*;
    use crate::counterfactual_service::{self, tests::until_marked};
    use crate::executor::counterfactual::{
        claim_ports::{
            store::tests::{root as results_root, seed},
            StoredClaimV1,
        },
        records::fork_operation,
        timelines::actor_results_root,
    };
    use pos_runtime::ErasureCoordinatorCompositionV1;
    use std::net::SocketAddr;

    /// Open the recovered host of `path` and run startup steps 2a to 5.
    fn open_at(
        path: &str,
        managed: (
            LocalForkAuthenticationCredentialsV1,
            ForkClassifierProfileV1,
        ),
        owntracks_owner_key: Option<&OwnTracksOwnerKey>,
        composition: &ErasureCoordinatorCompositionV1,
    ) -> io::Result<(Gateway, LocalForkAdmissionCoordinatorV1)> {
        let store = if owntracks_owner_key.is_some() {
            GatewayHostStoreV1::OwnTracks
        } else {
            GatewayHostStoreV1::Standard
        };
        open_recovered_erasure_host(
            StoreConfig::Sqlite {
                path: path.to_owned(),
            },
            store,
            composition,
        )
        .and_then(|host| {
            let mode = test_mode();
            open_with_credentials(
                crate::mode_profile::test_attach_host(host, &mode),
                managed,
                owntracks_owner_key,
                &mode,
                (PositiveRegistrationV1::Refused, std::convert::identity),
            )
        })
    }

    /// The loopback Fork-admission composition of the managed deployment
    /// over `socket`.
    fn fork_composition(socket: &Path) -> GatewayServeCompositionV1 {
        GatewayServeCompositionV1 {
            tcp_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            owntracks_owner_key: None,
            fork_admission_socket: Some(socket.to_path_buf()),
            ledger_source: None,
            network_grants: std::collections::BTreeSet::new(),
            listed_hosts: std::collections::BTreeSet::new(),
            bundle: None,
        }
    }

    /// The first `serve` of an empty store binds it to the Local mode.
    fn bind_world(world: &World) -> TestResult {
        let mut host = open_recovered_erasure_host(
            StoreConfig::Sqlite {
                path: world.path()?.to_owned(),
            },
            GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        bind_gateway_mode_v1(
            GatewayModeProfileIdV1::Local,
            fork_composition(&world.socket),
            &mut host,
        )?;
        Ok(())
    }

    fn test_mode() -> GatewayModeBindingV1 {
        crate::mode_profile::test_binding(GatewayModeProfileIdV1::Local, [])
    }
    use crate::{
        executor::{ForkAdmissionSubmissionErrorV1, ForkAdmissionSubmissionV1, StoreExecutor},
        local_fork_authentication::{
            test_credential_bytes_for_service, test_credentials_for_current_peer_with_seeds,
        },
        local_fork_classifier_profile::{
            test_profile_bytes, test_profile_source, CLASSIFIER_PROFILE_CREDENTIAL_NAME,
            MAX_CLASSIFIER_PROFILE_BYTES,
        },
        local_fork_coordinator::LocalForkDeliveryJournalV1,
        resident_service::ResidentPathsV1,
    };
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ciborium::value::Value;
    use pos_core::erasure::target_closure_digest;
    use pos_core::{
        ErasureAcknowledgementProvenanceV1, ErasureAdministrativeResolutionV1,
        ErasureApplicabilityDecisionV1, ErasureArtifactClassV1,
        ErasureAtomicFreezeAdmissionInputV1, ErasureAtomicFreezeAdmissionV1,
        ErasureAtomicFreezeResultV1, ErasureAuthorizationDecisionV1, ErasureCorrectionProvenanceV1,
        ErasureDestructionCommandV1, ErasureErrorV1, ErasureForkAdmissionInputV1,
        ErasureForkScopeRequirementV1, ErasureFreezeAdmissionEvidenceInputV1,
        ErasureFreezeAdmissionEvidenceV1, ErasureFreezeApplicabilityRowV1,
        ErasureFreezeAuthorizationEvidenceInputV1, ErasureFreezeAuthorizationEvidenceV1,
        ErasureInventoryCategoryV1, ErasureKeyRoleV1, ErasureLifecycleV1, ErasureObligationInputV1,
        ErasureObligationSetInputV1, ErasureObligationSetV1, ErasureObligationV1,
        ErasureReceiptInputV1, ErasureReferenceV1, ErasureRequestInputV1, ErasureRequestV1,
        ErasureRequiredTargetV1, ErasureScopeCommitmentInputV1, ErasureScopeCommitmentV1,
        ErasureScopeExtensionInputV1, ErasureScopeExtensionV1, ErasureScopeV1,
        ErasureStateTransitionV1, ErasureVerifiedTopologyObservationV1, EventStore as _,
        TimelineId, TimelineMeta,
    };
    use pos_runtime::{
        ErasureAuthorityReadViewV1, ErasureCoordinatorAuthorityV1, ErasureExecutionHostV1,
        ErasureHostStatusV1,
    };
    use rusqlite::{params, OptionalExtension as _};
    use std::{
        collections::BTreeMap,
        io::{Read as _, Write as _},
        net::Shutdown,
        os::unix::{fs::PermissionsExt as _, net::UnixStream},
        sync::{atomic::AtomicBool, Mutex, PoisonError},
        time::Instant,
    };
    use tower::ServiceExt as _;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    pub(crate) const BIND_OK: [u8; 10] = [0x84, 0x65, b'F', b'A', b'R', b'L', b'1', 1, 0, 0x82];

    pub(crate) fn rejected(code: u8) -> Vec<u8> {
        vec![0x84, 0x65, b'F', b'A', b'R', b'L', b'1', 1, code, 0xf6]
    }

    fn protected_credential_file(directory: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
        let path = directory.join(name);
        if path.exists() {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        fs::write(&path, bytes)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o400))
    }

    fn protected_credentials(
        directory: &Path,
        adapter_seed: [u8; 32],
        host_seed: [u8; 32],
    ) -> io::Result<()> {
        let service_uid = rustix::process::geteuid().as_raw();
        let (auth, host) = test_credential_bytes_for_service(service_uid, adapter_seed, host_seed)
            .map_err(io::Error::other)?;
        protected_credential_file(directory, "pigloros.fork-admission-auth", &auth)?;
        protected_credential_file(directory, "pigloros.fork-admission-host-signer", &host)
    }

    fn protected_credential_directory(parent: &Path) -> io::Result<PathBuf> {
        let directory = parent.join("credentials");
        fs::create_dir(&directory)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        Ok(directory)
    }

    fn current_peer_credentials() -> io::Result<LocalForkAuthenticationCredentialsV1> {
        test_credentials_for_current_peer_with_seeds([7; 32], [8; 32]).map_err(io::Error::other)
    }

    /// Canonical FCP1 bytes with one empty-route row per descriptor byte.
    fn profile_bytes(descriptors: &[u8]) -> io::Result<Vec<u8>> {
        descriptors
            .iter()
            .map(|descriptor| test_profile_source(*descriptor, Vec::new()))
            .collect::<Result<Vec<_>, _>>()
            .map(|rows| test_profile_bytes(&rows))
            .map_err(io::Error::other)
    }

    fn profile_from(descriptors: &[u8]) -> io::Result<ForkClassifierProfileV1> {
        ForkClassifierProfileV1::from_canonical_cbor(&profile_bytes(descriptors)?)
            .map_err(io::Error::other)
    }

    /// The startup-step-1 inputs of the fixtures: the current-peer
    /// credentials and an FCP1 row for the FAL1 Fork descriptor `[7; 32]`.
    fn current_peer_managed() -> io::Result<(
        LocalForkAuthenticationCredentialsV1,
        ForkClassifierProfileV1,
    )> {
        Ok((current_peer_credentials()?, profile_from(&[7])?))
    }

    /// Write the FCP1 classifier profile credential.
    fn install_profile(directory: &Path, profile: &[u8]) -> io::Result<()> {
        protected_credential_file(directory, CLASSIFIER_PROFILE_CREDENTIAL_NAME, profile)
    }

    /// Write the Fork-admission credentials and classifier profile.
    fn managed_credentials(
        directory: &Path,
        (adapter_seed, host_seed): ([u8; 32], [u8; 32]),
        profile: &[u8],
    ) -> io::Result<()> {
        protected_credentials(directory, adapter_seed, host_seed)?;
        install_profile(directory, profile)
    }

    pub(crate) fn bind_payload(operation: u8) -> Vec<u8> {
        [0x83, 0x64, b'F', b'A', b'L', b'1', 1, 0x82, 1, 0x58, 0x20]
            .into_iter()
            .chain([operation; 32])
            .collect()
    }

    pub(crate) fn fork_payload(operation: u8, parent: TimelineId) -> io::Result<Vec<u8>> {
        let value = Value::Array(vec![
            Value::Text("FAL1".to_owned()),
            Value::Integer(1.into()),
            Value::Array(vec![
                Value::Integer(2.into()),
                Value::Bytes(vec![operation; 32]),
                Value::Bytes(parent.inner().to_bytes().to_vec()),
                Value::Integer(0.into()),
                Value::Bytes(vec![7; 32]),
                Value::Bytes(vec![8; 32]),
                Value::Bool(false),
                Value::Text("listener-child".to_owned()),
            ]),
        ]);
        let mut payload = Vec::new();
        ciborium::into_writer(&value, &mut payload).map_err(io::Error::other)?;
        Ok(payload)
    }

    fn frame(payload: &[u8]) -> io::Result<Vec<u8>> {
        let length = u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "test FAL1 too large"))?;
        Ok([length.to_be_bytes().as_slice(), payload].concat())
    }

    pub(crate) fn request(socket: &Path, payload: &[u8], fragmented: bool) -> io::Result<Vec<u8>> {
        let mut stream = UnixStream::connect(socket)?;
        let frame = frame(payload)?;
        if fragmented {
            for fragment in frame.chunks(3) {
                stream.write_all(fragment)?;
            }
        } else {
            stream.write_all(&frame)?;
        }
        stream.shutdown(Shutdown::Write)?;
        let mut prefix = [0_u8; 4];
        stream.read_exact(&mut prefix)?;
        let length = usize::try_from(u32::from_be_bytes(prefix)).map_err(io::Error::other)?;
        let mut response = vec![0; length];
        stream.read_exact(&mut response)?;
        Ok(response)
    }

    /// Wait until the serve answers on its socket, which it binds last.
    async fn until_listening(socket: &Path) {
        for _ in 0..200 {
            if UnixStream::connect(socket).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn disconnect_after_complete_request(socket: &Path, payload: &[u8]) -> io::Result<()> {
        let mut stream = UnixStream::connect(socket)?;
        stream.write_all(&frame(payload)?)?;
        stream.shutdown(Shutdown::Both)
    }

    fn request_without_half_close(socket: &Path, payload: &[u8]) -> io::Result<()> {
        let mut stream = UnixStream::connect(socket)?;
        stream.write_all(&frame(payload)?)?;
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        let mut byte = [0_u8; 1];
        match stream.read(&mut byte) {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                Ok(())
            }
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "listener closed an incomplete request before its EOF",
            )),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "listener answered before the request half-close",
            )),
            Err(error) => Err(error),
        }
    }

    fn trailing_byte_request(socket: &Path, payload: &[u8]) -> io::Result<()> {
        let mut stream = UnixStream::connect(socket)?;
        stream.write_all(&frame(payload)?)?;
        stream.write_all(&[0])?;
        stream.shutdown(Shutdown::Write)?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        let mut byte = [0_u8; 1];
        match stream.read(&mut byte)? {
            0 => Ok(()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "listener answered a request with trailing bytes",
            )),
        }
    }

    /// The child and admission digest of a successful FARL1 Fork result.
    pub(crate) fn fork_result(response: &[u8]) -> io::Result<(TimelineId, [u8; 32])> {
        let invalid =
            |message: &str| io::Error::new(io::ErrorKind::InvalidData, message.to_owned());
        let Value::Array(fields) = ciborium::from_reader(response).map_err(io::Error::other)?
        else {
            return Err(invalid("FARL1 must be an array"));
        };
        let [Value::Text(marker), Value::Integer(version), Value::Integer(code), Value::Array(result)] =
            fields.as_slice()
        else {
            return Err(invalid("invalid FARL1 fields"));
        };
        if marker != "FARL1" || *version != 1.into() || *code != 0.into() {
            return Err(invalid("FARL1 is not successful"));
        }
        let [Value::Integer(kind), Value::Bytes(child), Value::Bytes(admission)] =
            result.as_slice()
        else {
            return Err(invalid("FARL1 is not a Fork result"));
        };
        if *kind != 2.into() {
            return Err(invalid("FARL1 kind is not Fork"));
        }
        let child: [u8; 16] = child
            .as_slice()
            .try_into()
            .map_err(|_| invalid("invalid Fork child ID"))?;
        let admission = admission
            .as_slice()
            .try_into()
            .map_err(|_| invalid("invalid admission digest"))?;
        Ok((
            TimelineId::from_ulid(ulid::Ulid::from_bytes(child)),
            admission,
        ))
    }

    /// The three managed credentials by name, as `serve` loads them.
    ///
    /// FACR1 and FAHK1 are those of this process's service uid under the
    /// fixture seeds, and FCP1 holds the row of the Fork descriptor `[7; 32]`.
    pub(crate) fn managed_credentials_for_test() -> io::Result<Vec<(&'static str, Vec<u8>)>> {
        let (auth, host) = test_credential_bytes_for_service(
            rustix::process::geteuid().as_raw(),
            [7; 32],
            [8; 32],
        )
        .map_err(io::Error::other)?;
        let profile = profile_bytes(&[7])?;
        Ok(crate::local_fork_authentication::MANAGED_CREDENTIAL_NAMES
            .into_iter()
            .zip([auth, host, profile])
            .collect())
    }

    /// Provision the current-peer FAH1 into the bound store at `sqlite_path`.
    ///
    /// It runs as the offline provisioner does, with the current-peer
    /// credentials of the fixture seeds, so this process may call the
    /// managed listener.
    pub(crate) fn provision_current_peer_for_test(sqlite_path: &str) -> io::Result<()> {
        provision_bound_store(sqlite_path, &current_peer_credentials()?)
    }

    /// The host of `deployment`, bound to its mode, with `erasure` holding
    /// the resident keys at `resident_paths`. Without them it holds none:
    /// the keys of the default paths are the host's own.
    fn bound_managed_host(
        deployment: ManagedLocalForkAdmissionV1<'_>,
        mut erasure: LocalErasureServeV1,
        resident_paths: Option<ResidentPathsV1>,
        limits: pos_core::ErasureRecoveryLimitsV1,
    ) -> io::Result<(
        ErasureExecutionHostV1,
        GatewayModeBindingV1,
        LocalErasureServeV1,
    )> {
        let held = resident_paths.is_some();
        if let Some((source, paths)) = erasure.resident.as_mut().zip(resident_paths) {
            source.paths = paths;
        }
        let mut host = ErasureExecutionHostV1::open_with_authority(
            StoreConfig::Sqlite {
                path: deployment.sqlite_path.to_owned(),
            },
            erasure.composition(),
            limits,
        )
        .map_err(crate::startup::erasure_host_failure)?;
        let mode = bind_gateway_mode_v1(deployment.profile, deployment.composition, &mut host)
            .map_err(io::Error::other)?;
        if held {
            erasure = erasure
                .hold_resident_keys(&mut host)
                .map_err(io::Error::other)?;
        }
        Ok((host, mode, erasure))
    }

    /// The managed serve with `--require-local-erasure` of the store at
    /// `sqlite_path`, up to its TCP bind, over a host recovered with
    /// `limits`.
    ///
    /// It runs the steps of [`serve_managed_local_fork_admission`] and
    /// `serve_started` in their order: the managed and Local erasure
    /// credentials of `credential_directory`, the host, the Local mode
    /// binding over the Fork-admission `socket`, the startup sweep, the
    /// Gateway with its Fork-admission slot and the listener. The loaded
    /// FACR1 registers no peer of this process, whose uid is its service
    /// uid, so the listener runs the current-peer credentials of the same
    /// seeds, whose FAH1 [`provision_current_peer_for_test`] provisioned.
    pub(crate) fn start_managed_for_test(
        sqlite_path: &str,
        credentials: (&Path, &Path),
        (socket, resident_paths): (&Path, Option<ResidentPathsV1>),
        limits: pos_core::ErasureRecoveryLimitsV1,
    ) -> io::Result<(Gateway, LocalForkAdmissionListenerV1, LocalErasureStartV1)> {
        let (gateway, coordinator, erasure, _) =
            open_managed_for_test(sqlite_path, credentials, (socket, resident_paths), limits)?;
        let listener = start_listener(coordinator, socket)?;
        Ok((gateway, listener, erasure))
    }

    /// The composition of [`start_managed_for_test`] served by
    /// `serve_started` until `shutdown`: a handle on its Gateway and the serve.
    pub(crate) fn served_managed_for_test<S: Future<Output = ()> + Send + 'static>(
        sqlite_path: &str,
        credentials: (&Path, &Path),
        (socket, resident_paths): (&Path, Option<ResidentPathsV1>),
        limits: pos_core::ErasureRecoveryLimitsV1,
        shutdown: S,
    ) -> io::Result<(
        Gateway,
        impl Future<Output = Result<(), ServeError>> + use<S>,
    )> {
        let (gateway, coordinator, erasure, mode) =
            open_managed_for_test(sqlite_path, credentials, (socket, resident_paths), limits)?;
        let handle = gateway.clone();
        let serving = async move {
            serve_started(
                (gateway, coordinator),
                &mode,
                shutdown,
                (LedgerView::default(), LedgerWriteMode::Disabled),
                erasure,
            )
            .await
        };
        Ok((handle, serving))
    }

    #[test]
    fn the_managed_serve_opens_its_store_with_the_chosen_rollover() -> io::Result<()> {
        let world = unprovisioned_world()?;
        for rollover in [SegmentRolloverV1::Off, SegmentRolloverV1::Active] {
            let deployment = ManagedLocalForkAdmissionV1 {
                sqlite_path: world.path()?,
                credential_directory: world.runtime.path(),
                profile: GatewayModeProfileIdV1::Local,
                composition: fork_composition(&world.socket),
                owntracks_owner_key: None,
                ledger: LedgerConfig::new(None, false),
                local_erasure_trust_state: None,
                registration: PositiveRegistrationV1::Refused,
                resident_second_place: None,
                require_export_signer: false,
                segment_rollover: rollover,
            };
            let erasure = LocalErasureServeV1::for_serve(None).map_err(io::Error::other)?;
            let host = open_managed_host(&deployment, &erasure).map_err(io::Error::other)?;
            assert_eq!(host.segment_rollover_for_test(), rollover);
        }
        Ok(())
    }

    fn open_managed_for_test(
        sqlite_path: &str,
        (credential_directory, trust_state): (&Path, &Path),
        (socket, resident_paths): (&Path, Option<ResidentPathsV1>),
        limits: pos_core::ErasureRecoveryLimitsV1,
    ) -> io::Result<(
        Gateway,
        LocalForkAdmissionCoordinatorV1,
        LocalErasureStartV1,
        GatewayModeBindingV1,
    )> {
        let deployment = ManagedLocalForkAdmissionV1 {
            sqlite_path,
            credential_directory,
            profile: GatewayModeProfileIdV1::Local,
            composition: fork_composition(socket),
            owntracks_owner_key: None,
            ledger: LedgerConfig::new(None, false),
            local_erasure_trust_state: Some(trust_state),
            registration: PositiveRegistrationV1::Refused,
            resident_second_place: None,
            require_export_signer: false,
            segment_rollover: SegmentRolloverV1::Active,
        };
        let (LocalForkAdmissionCredentialsV1 { profile, .. }, erasure) =
            managed_credentials_and_erasure(&deployment).map_err(io::Error::other)?;
        let (mut host, mode, erasure) =
            bound_managed_host(deployment, erasure, resident_paths, limits)?;
        let erasure = erasure.start(&mut host);
        let (gateway, coordinator) = open_with_credentials(
            host,
            (current_peer_credentials()?, profile),
            None,
            &mode,
            (PositiveRegistrationV1::Refused, std::convert::identity),
        )?;
        Ok((gateway, coordinator, erasure, mode))
    }

    struct World {
        _directory: tempfile::TempDir,
        runtime: tempfile::TempDir,
        database: PathBuf,
        socket: PathBuf,
    }

    impl World {
        fn path(&self) -> io::Result<&str> {
            self.database
                .to_str()
                .ok_or_else(|| io::Error::other("temporary database path is not UTF-8"))
        }
    }

    fn unprovisioned_world() -> io::Result<World> {
        let directory = tempfile::tempdir()?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        let runtime = tempfile::tempdir()?;
        fs::set_permissions(runtime.path(), fs::Permissions::from_mode(0o750))?;
        let database = directory.path().join("gateway.db");
        let socket = runtime.path().join("fork-admission.sock");
        Ok(World {
            _directory: directory,
            runtime,
            database,
            socket,
        })
    }

    /// A database with FAH1 provisioned for the current-peer credentials and
    /// one root Timeline per name.
    fn provisioned_world(parents: &[&str]) -> TestResult<(World, Vec<TimelineId>)> {
        let world = unprovisioned_world()?;
        let mut store = SqliteStore::open(world.path()?)?;
        crate::mode_profile::bind_test_store(&mut store, GatewayModeProfileIdV1::Local)?;
        let parents = parents
            .iter()
            .map(|name| store.create_timeline(name).map(|timeline| timeline.id()))
            .collect::<Result<Vec<_>, _>>()?;
        crate::local_principal::provision_local_principal(
            &mut store,
            &crate::local_principal::LocalPrincipalProvisionV1::try_new(
                &pos_core::PrincipalRefV1::try_new([7; 16], "local")?,
                [fork_test_actor()],
                [
                    crate::GatewayOperationV1::APPEND_SIGNAL,
                    crate::GatewayOperationV1::READ_EVENTS,
                ],
            )?,
        )?;
        provision_with_credentials(&mut store, &current_peer_credentials()?)?;
        drop(store);
        Ok((world, parents))
    }

    fn start(
        world: &World,
        composition: &ErasureCoordinatorCompositionV1,
    ) -> TestResult<(Gateway, LocalForkAdmissionListenerV1)> {
        let (gateway, coordinator) =
            open_at(world.path()?, current_peer_managed()?, None, composition)?;
        let listener = start_listener(coordinator, &world.socket)?;
        Ok((gateway, listener))
    }

    async fn stop(
        world: &World,
        gateway: Gateway,
        listener: LocalForkAdmissionListenerV1,
    ) -> TestResult {
        listener.stop().await?;
        assert!(!world.socket.exists());
        gateway.shutdown().await?;
        Ok(())
    }

    /// Timelines, FAR1, operation rows, POB1 rows, and the wall fence, read
    /// through an independent connection.
    fn graph_rows(world: &World) -> rusqlite::Result<[i64; 5]> {
        let connection = rusqlite::Connection::open(&world.database)?;
        let mut rows = [0; 5];
        for (slot, query) in rows.iter_mut().zip([
            "SELECT COUNT(*) FROM timelines",
            "SELECT COUNT(*) FROM fork_admissions",
            "SELECT COUNT(*) FROM fork_admission_operations",
            "SELECT COUNT(*) FROM fork_principal_owner_bindings",
            "SELECT last_authority_wall_time FROM fork_admission_authority WHERE singleton = 1",
        ]) {
            *slot = connection.query_row(query, [], |row| row.get(0))?;
        }
        Ok(rows)
    }

    fn delivery_state(world: &World, operation: u8) -> rusqlite::Result<Option<i64>> {
        rusqlite::Connection::open(&world.database)?
            .query_row(
                "SELECT state FROM fork_delivery_journal WHERE operation_id = ?1",
                params![[operation; 32].as_slice()],
                |row| row.get(0),
            )
            .optional()
    }

    fn wait_for_delivery_state(world: &World, operation: u8, expected: i64) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let observed = delivery_state(world, operation);
            if matches!(observed, Ok(Some(state)) if state == expected) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("expected durable delivery state {expected}, observed {observed:?}"),
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    async fn http(gateway: &Gateway, request: Request<Body>) -> TestResult<StatusCode> {
        let app = crate::router(AppState {
            gateway: gateway.clone(),
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Disabled,
        });
        let response = app.oneshot(request).await?;
        Ok(response.status())
    }

    async fn health(gateway: &Gateway) -> TestResult<StatusCode> {
        let request = Request::builder()
            .header("host", "localhost")
            .uri("/health")
            .body(Body::empty())?;
        let status = http(gateway, request).await?;
        Ok(status)
    }

    /// The entity the Local Principal of every provisioned world acts as.
    fn fork_test_actor() -> pos_core::EntityId {
        pos_core::EntityId::from_ulid(ulid::Ulid::from_parts(1_361, 7))
    }

    async fn read_status(gateway: &Gateway, timeline: TimelineId) -> TestResult<StatusCode> {
        let request = Request::builder()
            .header("host", "localhost")
            .uri(format!("/v1/timelines/{timeline}/events"))
            .header(
                crate::operation::ACTOR_ENTITY_HEADER,
                fork_test_actor().to_string(),
            )
            .body(Body::empty())?;
        let status = http(gateway, request).await?;
        Ok(status)
    }

    async fn append_status(gateway: &Gateway, timeline: TimelineId) -> TestResult<StatusCode> {
        let body = serde_json::json!({
            "entity_id": fork_test_actor().to_string(),
            "dimension": "trust",
            "value": 0.4,
        });
        let request = Request::builder()
            .header("host", "localhost")
            .method("POST")
            .uri(format!("/v1/timelines/{timeline}/signals"))
            .header("content-type", "application/json")
            .header(
                crate::operation::ACTOR_ENTITY_HEADER,
                fork_test_actor().to_string(),
            )
            .body(Body::from(body.to_string()))?;
        let status = http(gateway, request).await?;
        Ok(status)
    }

    async fn inventory_generation(
        gateway: &Gateway,
        timeline: TimelineId,
    ) -> TestResult<Option<ErasureReferenceV1>> {
        let page = gateway
            .read_events_page_authorized_at_generation(
                &timeline.to_string(),
                0,
                1,
                crate::GatewayAuthorizationRequest::read(
                    fork_test_actor(),
                    timeline,
                    0,
                    1,
                    pos_core::WallTime::now(),
                ),
                None,
            )
            .await?;
        Ok(page.inventory_generation)
    }

    // Test-only erasure authority (equivalent to the Gateway integration
    // test `HealthAuthority`), injected only through the startup seam.

    const fn reference(value: u8) -> ErasureReferenceV1 {
        ErasureReferenceV1::from_digest([value; 32])
    }

    fn persistence_request() -> Result<ErasureRequestV1, ErasureErrorV1> {
        ErasureRequestV1::new(ErasureRequestInputV1 {
            request: reference(1),
            subject: reference(2),
            scope: ErasureScopeV1::PrivateSubjectData,
            selectors: vec![reference(3)],
            requester: reference(4),
            authorization: reference(5),
            policy: reference(6),
            request_position: 9,
            horizon_position: 20,
            provenance: reference(7),
        })
    }

    const fn persistence_target() -> ErasureRequiredTargetV1 {
        ErasureRequiredTargetV1 {
            artifact_class: ErasureArtifactClassV1::TimelineReplay,
            artifact_digest: reference(10),
            key_role: ErasureKeyRoleV1::DataEncryption,
            key_digest: reference(11),
            replica_set: reference(12),
            replica_id: reference(13),
        }
    }

    fn obligation(
        request: ErasureReferenceV1,
        target: ErasureRequiredTargetV1,
    ) -> Result<ErasureObligationV1, ErasureErrorV1> {
        ErasureObligationV1::new(ErasureObligationInputV1 {
            category: ErasureInventoryCategoryV1::Artifact,
            target,
            owner: target.replica_id,
            command_identity: pos_core::destruction_command_reference(request, target),
        })
    }

    const fn freeze_transition() -> ErasureStateTransitionV1 {
        ErasureStateTransitionV1 {
            lifecycle: ErasureLifecycleV1::AccessFrozen,
            freeze_position: Some(10),
            pending_owners: Vec::new(),
            failed_owners: Vec::new(),
            acknowledged_targets: Vec::new(),
            replay_claim: pos_core::ErasureReplayClaimV1::Exact,
            provenance: reference(11),
        }
    }

    fn freeze_evidence(
        request: ErasureReferenceV1,
        scope_commitment: ErasureReferenceV1,
        (obligation_set, targets, obligations): (
            &ErasureObligationSetV1,
            &[ErasureRequiredTargetV1],
            &[ErasureObligationV1],
        ),
        (freeze_position, evidence): (u64, &[u8]),
    ) -> Result<
        (
            ErasureFreezeAdmissionEvidenceV1,
            ErasureFreezeAuthorizationEvidenceV1,
        ),
        ErasureErrorV1,
    > {
        let owners = obligations
            .iter()
            .map(|obligation| {
                (
                    (obligation.category(), obligation.target()),
                    obligation.owner(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let mut applicability_matrix = Vec::new();
        for category in ErasureInventoryCategoryV1::CANONICAL {
            for (target_index, target) in targets.iter().enumerate() {
                let owner = owners.get(&(category, *target)).copied();
                applicability_matrix.push(ErasureFreezeApplicabilityRowV1::new(
                    category,
                    u64::try_from(target_index).map_err(|_| ErasureErrorV1::ScopeInvalid)?,
                    if owner.is_some() {
                        ErasureApplicabilityDecisionV1::Applicable
                    } else {
                        ErasureApplicabilityDecisionV1::Inapplicable
                    },
                    owner,
                )?);
            }
        }
        let admission_input = ErasureFreezeAdmissionEvidenceInputV1 {
            request,
            scope_commitment,
            obligation_set: obligation_set.reference(),
            applicability_matrix,
            freeze_position,
            policy: obligation_set.policy(),
            trust: obligation_set.trust(),
            authorization_provenance: reference(0),
        };
        let provisional = ErasureFreezeAdmissionEvidenceV1::new(admission_input.clone())?;
        let authorization =
            ErasureFreezeAuthorizationEvidenceV1::new(ErasureFreezeAuthorizationEvidenceInputV1 {
                admission_body_digest: provisional.authorization_body_digest()?,
                policy: obligation_set.policy(),
                trust: obligation_set.trust(),
                evidence: evidence.to_vec(),
            })?;
        let admission =
            ErasureFreezeAdmissionEvidenceV1::new(ErasureFreezeAdmissionEvidenceInputV1 {
                authorization_provenance: authorization.reference(),
                ..admission_input
            })?;
        Ok((admission, authorization))
    }

    /// A test authority that admits Forks.
    ///
    /// It classifies every tracked Timeline as unaffected until the request's
    /// access freeze commits `scope`; afterwards `scope` is its included
    /// scope. A candidate child is tracked when it is first observed.
    #[derive(Default)]
    pub struct ForkTestAuthority {
        timelines: Mutex<Vec<TimelineId>>,
        scope: Mutex<Vec<TimelineId>>,
        frozen: AtomicBool,
        deny_topology: AtomicBool,
    }

    impl ForkTestAuthority {
        fn track(&self, timeline: TimelineId) {
            let mut timelines = self
                .timelines
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !timelines.contains(&timeline) {
                timelines.push(timeline);
            }
        }

        fn scope(&self, timeline: TimelineId) {
            self.track(timeline);
            self.scope
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(timeline);
        }

        fn observation(
            &self,
            manifest: ErasureReferenceV1,
        ) -> Result<ErasureVerifiedTopologyObservationV1, ErasureErrorV1> {
            if self.deny_topology.load(Ordering::Acquire) {
                return Err(ErasureErrorV1::TrustSnapshotInvalid);
            }
            let scope = if self.frozen.load(Ordering::Acquire) {
                self.scope
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            } else {
                Vec::new()
            };
            let (bindings, unaffected): (Vec<_>, Vec<_>) = self
                .timelines
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .copied()
                .partition(|timeline| scope.contains(timeline));
            Ok(ErasureVerifiedTopologyObservationV1::new(
                manifest,
                bindings
                    .into_iter()
                    .map(|timeline| (timeline, reference(9)))
                    .collect(),
                unaffected,
            ))
        }
    }

    impl ErasureCoordinatorAuthorityV1 for ForkTestAuthority {
        fn validate_freeze_authorization_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            admission: &ErasureFreezeAdmissionEvidenceV1,
            authorization: &ErasureFreezeAuthorizationEvidenceV1,
        ) -> Result<(), ErasureErrorV1> {
            authorization.verify_admission_body_binding(admission)
        }

        fn validate_scope_extension_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn validate_administrative_resolution_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _resolution: &ErasureAdministrativeResolutionV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn validate_attempt_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &pos_core::ErasureRequestV1,
            _admission: &pos_core::ErasureRetryAdmissionV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn validate_acknowledgement_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _acknowledgement: &pos_core::ErasureAcknowledgementProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn validate_receipt_with_view(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _attempt: &pos_core::ErasureRetryAdmissionV1,
            _receipt: &pos_core::ErasureReceiptV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn verified_topology_observation(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            manifest_digest: ErasureReferenceV1,
        ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
            self.observation(manifest_digest).map(Some)
        }

        fn verified_topology_observation_for_candidate(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            manifest_digest: ErasureReferenceV1,
            candidate: &TimelineMeta,
        ) -> Result<Option<ErasureVerifiedTopologyObservationV1>, ErasureErrorV1> {
            self.track(candidate.id);
            self.observation(manifest_digest).map(Some)
        }

        fn authenticate(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn admit_authorization(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _provenance: ErasureReferenceV1,
            decision: ErasureAuthorizationDecisionV1,
        ) -> Result<(), ErasureErrorV1> {
            (decision == ErasureAuthorizationDecisionV1::Authorized)
                .then_some(())
                .ok_or(ErasureErrorV1::Unauthorized)
        }

        fn admit_corrected_submission(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: &ErasureRequestV1,
            _correction: &ErasureCorrectionProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn admit_atomic_freeze(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            request: ErasureReferenceV1,
            requested: &ErasureStateTransitionV1,
        ) -> Result<ErasureAtomicFreezeResultV1, ErasureErrorV1> {
            let target = persistence_target();
            let targets = vec![target];
            let obligations = vec![obligation(request, target)?];
            let obligation_set = ErasureObligationSetV1::new(ErasureObligationSetInputV1 {
                request,
                obligations: obligations
                    .iter()
                    .map(ErasureObligationV1::reference)
                    .collect(),
                policy: reference(6),
                trust: reference(8),
            })?;
            let mut scope_timeline_ids = self
                .scope
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            scope_timeline_ids.sort_unstable();
            let scope = ErasureScopeCommitmentInputV1 {
                request,
                scope_members: vec![reference(9)],
                scope_timeline_ids,
                target_closure: target_closure_digest(&targets),
                lineage_rule: Some(reference(100)),
            };
            let scope_commitment = ErasureScopeCommitmentV1::new(scope.clone())?;
            let freeze_position = requested
                .freeze_position
                .ok_or(ErasureErrorV1::ScopeInvalid)?;
            let evidence = requested.provenance.digest();
            let (freeze_admission_evidence, freeze_authorization_evidence) = freeze_evidence(
                request,
                scope_commitment.reference(),
                (&obligation_set, &targets, &obligations),
                (freeze_position, &evidence),
            )?;
            let admission =
                ErasureAtomicFreezeAdmissionV1::new(ErasureAtomicFreezeAdmissionInputV1 {
                    targets,
                    scope,
                    obligations,
                    obligation_set,
                    freeze_position,
                    freeze_admission_evidence,
                    freeze_authorization_evidence,
                })?;
            self.frozen.store(true, Ordering::Release);
            Ok(ErasureAtomicFreezeResultV1::Admitted(Box::new(admission)))
        }

        fn admit_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn admit_fork_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _extension: &ErasureScopeExtensionV1,
            _input: &ErasureForkAdmissionInputV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn resolve_fork_child_scope(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _parent: TimelineId,
            _child: &TimelineMeta,
        ) -> Result<ErasureReferenceV1, ErasureErrorV1> {
            Ok(reference(19))
        }

        fn resolve_fork_scope_extension(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            requirement: ErasureForkScopeRequirementV1,
            input: &ErasureForkAdmissionInputV1,
        ) -> Result<ErasureScopeExtensionV1, ErasureErrorV1> {
            ErasureScopeExtensionV1::new(ErasureScopeExtensionInputV1 {
                request: requirement.request(),
                scope_commitment: requirement.scope_commitment(),
                fork: input.child_scope,
                child_timeline: input.child.id,
                lineage_rule: requirement.lineage_rule(),
                predecessor_extension: requirement.predecessor_extension(),
                admission_provenance: reference(20),
            })
        }

        fn admit_administrative_resolution(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _resolution: &ErasureAdministrativeResolutionV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn dispatch_destruction(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _request: ErasureReferenceV1,
            _commands: &[ErasureDestructionCommandV1],
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn admit_attempt(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            admission: &pos_core::ErasureRetryAdmissionV1,
        ) -> Result<pos_core::ErasureAttemptQuotaReservationV1, ErasureErrorV1> {
            Ok(pos_core::ErasureAttemptQuotaReservationV1::new(
                admission.reference(),
                reference(50),
            ))
        }

        fn admit_acknowledgement(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _acknowledgement: &ErasureAcknowledgementProvenanceV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }

        fn admit_receipt(
            &self,
            _view: &dyn ErasureAuthorityReadViewV1,
            _input: &ErasureReceiptInputV1,
        ) -> Result<(), ErasureErrorV1> {
            Ok(())
        }
    }

    fn test_composition(
        authority: &Arc<ForkTestAuthority>,
    ) -> TestResult<ErasureCoordinatorCompositionV1> {
        let plugin: Arc<dyn ErasureCoordinatorAuthorityV1> = authority.clone();
        let composition = ErasureCoordinatorCompositionV1::new(plugin, reference(30))?;
        Ok(composition)
    }

    fn open_test_host(
        world: &World,
        composition: &ErasureCoordinatorCompositionV1,
    ) -> TestResult<ErasureExecutionHostV1> {
        let host = ErasureExecutionHostV1::open_with_authority(
            StoreConfig::Sqlite {
                path: world.path()?.to_owned(),
            },
            composition,
            pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
        )?;
        Ok(host)
    }

    /// Submit and authorize the one erasure request of the test authority
    /// through a separate, already dropped host session.
    fn authorize_request(
        world: &World,
        composition: &ErasureCoordinatorCompositionV1,
    ) -> TestResult {
        let mut host = open_test_host(world, composition)?;
        let request = persistence_request()?;
        let mut commands = host.command_sender()?;
        commands.submit_erasure_request(request.clone(), request.provenance())?;
        commands.authorize_erasure_request(request.reference(), reference(32))?;
        Ok(())
    }

    /// Commit the access freeze of the authorized request.
    fn freeze_request(world: &World, composition: &ErasureCoordinatorCompositionV1) -> TestResult {
        let mut host = open_test_host(world, composition)?;
        let mut commands = host.command_sender()?;
        let frozen =
            commands.freeze_access(persistence_request()?.reference(), &freeze_transition())?;
        assert_eq!(frozen.lifecycle(), ErasureLifecycleV1::AccessFrozen);
        Ok(())
    }

    /// A world whose `parents[0]` is in the scope of one access-frozen
    /// request and whose other parents are proven unaffected.
    fn frozen_world(
        parents: &[&str],
    ) -> TestResult<(
        World,
        Vec<TimelineId>,
        Arc<ForkTestAuthority>,
        ErasureCoordinatorCompositionV1,
    )> {
        let (world, parents) = provisioned_world(parents)?;
        let (authority, composition) = freeze_first(&world, &parents)?;
        Ok((world, parents, authority, composition))
    }

    /// An erasure request that froze the first of `parents`, and its
    /// authority.
    fn freeze_first(
        world: &World,
        parents: &[TimelineId],
    ) -> TestResult<(Arc<ForkTestAuthority>, ErasureCoordinatorCompositionV1)> {
        let authority = Arc::new(ForkTestAuthority::default());
        for parent in parents {
            authority.track(*parent);
        }
        authority.scope(parents[0]);
        let composition = test_composition(&authority)?;
        authorize_request(world, &composition)?;
        freeze_request(world, &composition)?;
        Ok((authority, composition))
    }

    /// A root Timeline that the test actor owns, so that the actor may write
    /// to it through the HTTP routes.
    fn owned_root(world: &World, name: &str) -> TestResult<TimelineId> {
        let mut store = SqliteStore::open(world.path()?)?;
        store.bind_erasure_gate(Arc::new(pos_core::ErasureContainmentGateV1::new_test_open()))?;
        let meta = TimelineMeta::root_owned(name, fork_test_actor());
        Ok(store.create_timeline_with_meta(meta)?.id())
    }

    #[tokio::test]
    async fn listener_creates_one_fork_and_retries_its_result_for_the_same_principal() -> TestResult
    {
        let (world, parents) = provisioned_world(&["listener Fork parent"])?;
        let (gateway, listener) = start(&world, &ErasureCoordinatorCompositionV1::closed())?;
        assert_eq!(
            &request(&world.socket, &bind_payload(5), false)?[..10],
            &BIND_OK
        );
        let payload = fork_payload(6, parents[0])?;
        let first = fork_result(&request(&world.socket, &payload, false)?)?;
        assert_eq!(read_status(&gateway, first.0).await?, StatusCode::OK);
        wait_for_delivery_state(&world, 6, 3)?;
        let retry = fork_result(&request(&world.socket, &payload, false)?)?;
        assert_eq!(first, retry);
        assert_ne!(first.1, [0; 32]);
        assert_eq!(graph_rows(&world)?[..4], [2, 1, 2, 1]);
        assert_eq!(health(&gateway).await?, StatusCode::OK);
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    #[tokio::test]
    async fn listener_rejects_a_frozen_parent_without_writes_or_generation_change() -> TestResult {
        let (world, parents, _authority, composition) =
            frozen_world(&["a2 frozen parent", "a2 open parent"])?;
        let (gateway, listener) = start(&world, &composition)?;
        assert_eq!(
            &request(&world.socket, &bind_payload(9), false)?[..10],
            &BIND_OK
        );
        let generation = inventory_generation(&gateway, parents[1]).await?;
        assert!(generation.is_some());
        let before = graph_rows(&world)?;
        let payload = fork_payload(10, parents[0])?;
        assert_eq!(request(&world.socket, &payload, false)?, rejected(5));
        assert_eq!(graph_rows(&world)?, before);
        assert_eq!(delivery_state(&world, 10)?, None);
        assert_eq!(
            inventory_generation(&gateway, parents[1]).await?,
            generation
        );
        assert_eq!(gateway.erasure_status().await?, ErasureHostStatusV1::Ready);
        assert_eq!(health(&gateway).await?, StatusCode::OK);
        // The deleted Pending tuple answers the retry again, never Busy.
        assert_eq!(request(&world.socket, &payload, false)?, rejected(5));
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    #[tokio::test]
    async fn listener_refuses_the_erasure_host_timeline_as_a_fork_parent() -> TestResult {
        let (world, _) = provisioned_world(&[])?;
        let erasure_host = crate::local_principal::provision_erasure_host_timeline(world.path()?)?;
        let previews = pos_core::decision_previews_timeline();
        crate::startup::open_recovered_erasure_host(
            pos_store::StoreConfig::Sqlite {
                path: world.path()?.to_owned(),
            },
            crate::startup::GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        )?
        .command_sender()?
        .open_root_timeline(previews, "decision-previews")?;
        let (gateway, listener) = start(&world, &ErasureCoordinatorCompositionV1::closed())?;
        assert_eq!(
            gateway.host_timelines(),
            crate::host_timelines::HostTimelinesV1::new(Some(erasure_host))
        );
        assert_eq!(
            &request(&world.socket, &bind_payload(40), false)?[..10],
            &BIND_OK
        );
        let before = graph_rows(&world)?;
        for (fork, parent) in [(41, erasure_host), (42, previews)] {
            let payload = fork_payload(fork, parent)?;
            assert_eq!(request(&world.socket, &payload, false)?, rejected(4));
            assert_eq!(graph_rows(&world)?, before);
            assert_eq!(request(&world.socket, &payload, false)?, rejected(4));
        }
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    /// A listener over a Gateway that has run its counterfactual rebuild, as
    /// a serve path does before it binds the socket.
    async fn serving_world_with_results_roots(
        roots: [TimelineId; 2],
    ) -> TestResult<(World, Gateway, LocalForkAdmissionListenerV1)> {
        let (world, _) = provisioned_world(&[])?;
        create_results_roots(&world, roots)?;
        let closed = ErasureCoordinatorCompositionV1::closed();
        let (gateway, coordinator) =
            open_at(world.path()?, current_peer_managed()?, None, &closed)?;
        counterfactual_service::start(&gateway, false, Arc::default())
            .await?
            .stop()
            .await;
        let listener = start_listener(coordinator, &world.socket)?;
        Ok((world, gateway, listener))
    }

    /// Commit one claim to the world's store and leave it without a result.
    fn leave_a_claim_open(world: &World) -> TestResult<StoredClaimV1> {
        let host = open_closed_host(world)?;
        let mut host = crate::mode_profile::test_attach_host(host, &test_mode());
        Ok(seed(&mut host))
    }

    #[tokio::test]
    async fn a_failed_counterfactual_rebuild_refuses_the_start() -> TestResult {
        let (world, _) = provisioned_world(&[])?;
        let claim = leave_a_claim_open(&world)?;
        // The receipt of the claim's first member names no Timeline. It is
        // stored before the open: a later commit by another connection would
        // fail the read of the requests Timeline first.
        let operation = fork_operation(claim.claim_event_id, 0);
        rusqlite::Connection::open(&world.database)?.execute(
            "INSERT INTO erasure_fork_admissions (operation_digest, binding_digest, \
             expected_generation, child_scope, child_id, child_mode, parent_id, fork_seq, \
             successor_generation, receipt_digest) \
             VALUES (?1, ?2, ?2, ?2, 'no Timeline', '', '', 0, ?2, ?2)",
            params![operation.as_slice(), [0_u8; 32].as_slice()],
        )?;
        let started = open_at(
            world.path()?,
            current_peer_managed()?,
            None,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        let gateway = started.0.clone();
        let mode = crate::mode_profile::test_binding_of(
            GatewayModeProfileIdV1::Local,
            fork_composition(&world.socket),
        );
        let serve = serve_started(
            started,
            &mode,
            std::future::pending(),
            (LedgerView::default(), LedgerWriteMode::Disabled),
            LocalErasureStartV1::default(),
        );
        let served = tokio::time::timeout(Duration::from_secs(30), serve).await?;
        let refusal = served.err().map(|error| error.to_string());
        assert_eq!(
            refusal.as_deref(),
            Some("a Fork admission receipt did not read: RecoveryUnavailable")
        );
        assert!(!gateway.is_ready());
        drop(gateway);
        assert!(!world.socket.exists());
        Ok(())
    }

    /// The claim left open is ended after the restart, the rebuilt set the
    /// listener reads refuses its results root, and the serve stops in time.
    #[tokio::test]
    async fn a_restart_ends_an_open_claim_and_refuses_its_root_as_a_fork_parent() -> TestResult {
        let (world, _) = provisioned_world(&[])?;
        let claim = leave_a_claim_open(&world)?;
        let started = open_at(
            world.path()?,
            current_peer_managed()?,
            None,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        let gateway = started.0.clone();
        let mode = crate::mode_profile::test_binding_of(
            GatewayModeProfileIdV1::Local,
            fork_composition(&world.socket),
        );
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serve = serve_started(
            started,
            &mode,
            async move { drop(stopped.await) },
            (LedgerView::default(), LedgerWriteMode::Disabled),
            LocalErasureStartV1::default(),
        );
        tokio::pin!(serve);
        let socket = world.socket.clone();
        let client = async {
            let marked = until_marked(&gateway, 1).await;
            until_listening(&socket).await;
            let payload = fork_payload(91, results_root())?;
            let response = tokio::task::spawn_blocking(move || {
                let bound = request(&socket, &bind_payload(90), false)?;
                assert_eq!(&bound[..10], &BIND_OK);
                request(&socket, &payload, false)
            })
            .await??;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>((marked, response))
        };
        let (marked, response) = tokio::select! {
            served = &mut serve => {
                return Err(format!("the serve ended before the client: {served:?}").into());
            }
            answered = tokio::time::timeout(Duration::from_secs(30), client) => answered??
        };
        assert_eq!(marked, [claim.claim_event_id]);
        assert_eq!(response, rejected(4));
        assert!(stop.send(()).is_ok());
        tokio::time::timeout(Duration::from_secs(5), serve).await??;
        assert!(!gateway.is_ready());
        drop(gateway);
        assert!(!world.socket.exists());
        Ok(())
    }

    #[tokio::test]
    async fn an_allowed_registration_composes_over_the_fork_admission_host() -> TestResult {
        use crate::installed_profiles::tests::{Deployment, Row, LOCAL};

        let deployment = Deployment::provisioned(LOCAL).map_err(|error| error.to_string())?;
        pos_runtime::install_test_host_execution_profile_v1(
            "live-local-v1",
            LOCAL,
            deployment.bytes(Row::LiveLocal).to_vec(),
        );
        let tuples = deployment.tuples(&Row::ALL);
        let (world, _) = provisioned_world(&[])?;
        crate::launch_composition::tests::provision_body(&mut open_closed_host(&world)?)?;
        let host = crate::mode_profile::test_attach_host(open_closed_host(&world)?, &test_mode());
        let install = |gateway: Gateway| {
            gateway.with_table_profiles(&tuples, &deployment.path(), LOCAL, None)
        };
        let (gateway, coordinator) = open_with_credentials(
            host,
            current_peer_managed()?,
            None,
            &test_mode(),
            (PositiveRegistrationV1::Allowed, install),
        )?;
        assert!(gateway.registration_active());
        assert!(gateway.world_composed());
        crate::launch_composition::tests::assert_body_accepted(&gateway)?;
        drop(coordinator);
        gateway.shutdown().await?;
        drop(gateway);
        Ok(())
    }

    #[tokio::test]
    async fn only_an_allowed_registration_reads_the_recorded_world_bodies() -> TestResult {
        let (world, _) = provisioned_world(&[])?;
        crate::world_bodies::tests::append_raw(
            world.path()?,
            1,
            (
                crate::world_bodies::WORLD_BODIES_EVENT_TYPE_V1,
                b"no record",
            ),
        );
        let open = |registration| -> TestResult<_> {
            let host =
                crate::mode_profile::test_attach_host(open_closed_host(&world)?, &test_mode());
            Ok(open_with_credentials(
                host,
                current_peer_managed()?,
                None,
                &test_mode(),
                (registration, |gateway: Gateway| gateway),
            ))
        };
        let refusal = open(PositiveRegistrationV1::Allowed)?
            .err()
            .map(|error| error.to_string());
        assert_eq!(
            refusal,
            Some(crate::world_bodies::WorldBodiesErrorV1::Record.to_string())
        );
        let (gateway, coordinator) = open(PositiveRegistrationV1::Refused)??;
        drop(coordinator);
        gateway.shutdown().await?;
        drop(gateway);
        Ok(())
    }

    fn open_closed_host(world: &World) -> TestResult<ErasureExecutionHostV1> {
        Ok(crate::startup::open_recovered_erasure_host(
            pos_store::StoreConfig::Sqlite {
                path: world.path()?.to_owned(),
            },
            crate::startup::GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        )?)
    }

    fn create_results_roots(world: &World, roots: [TimelineId; 2]) -> TestResult {
        let mut host = open_closed_host(world)?;
        for root in roots {
            host.command_sender()?
                .open_root_timeline(root, "counterfactual-results")?;
        }
        Ok(())
    }

    fn fork_of(world: &World, operation: u8, parent: TimelineId) -> TestResult<Vec<u8>> {
        let payload = fork_payload(operation, parent)?;
        Ok(request(&world.socket, &payload, false)?)
    }

    /// Bind, then ask to Fork each parent in turn and return both responses.
    fn bind_and_fork(world: &World, parents: [TimelineId; 2]) -> TestResult<[Vec<u8>; 2]> {
        assert_eq!(
            &request(&world.socket, &bind_payload(50), false)?[..10],
            &BIND_OK
        );
        let first = fork_of(world, 51, parents[0])?;
        let second = fork_of(world, 52, parents[1])?;
        Ok([first, second])
    }

    #[tokio::test]
    async fn listener_refuses_a_granted_actors_results_root_as_a_fork_parent() -> TestResult {
        let granted = actor_results_root(fork_test_actor().inner(), 1);
        let ungranted = actor_results_root(ulid::Ulid::from_bytes([9; 16]), 1);
        let (world, gateway, listener) =
            serving_world_with_results_roots([granted, ungranted]).await?;
        let [refused, admitted] = bind_and_fork(&world, [granted, ungranted])?;
        assert_eq!(refused, rejected(4));
        assert_ne!(fork_result(&admitted)?.0, ungranted);
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    #[test]
    fn a_mode_the_store_does_not_record_composes_no_gateway() -> TestResult {
        let (world, _) = provisioned_world(&[])?;
        let host = crate::mode_profile::test_attach_host(open_closed_host(&world)?, &test_mode());
        let other = crate::mode_profile::test_binding(GatewayModeProfileIdV1::AirGapped, []);
        let refused = open_with_credentials(
            host,
            current_peer_managed()?,
            None,
            &other,
            (PositiveRegistrationV1::Refused, std::convert::identity),
        );
        assert_eq!(
            refused.err().map(|error| error.to_string()),
            Some(crate::mode_profile::GatewayModeErrorV1::ModeMismatch.to_string())
        );
        Ok(())
    }

    #[test]
    fn a_serve_that_listened_names_its_first_failure_by_a_fixed_text() {
        let named = |serve: Result<(), ()>, listener: Result<(), ()>, shutdown: Result<(), ()>| {
            listening_end(serve, listener, shutdown)
                .err()
                .map(|error| error.to_string())
        };
        let (ok, failed) = (Ok(()), Err(()));
        assert_eq!(
            named(failed, failed, failed).as_deref(),
            Some("serve-failed")
        );
        assert_eq!(
            named(ok, failed, failed).as_deref(),
            Some("fork-listener-failed")
        );
        assert_eq!(named(ok, ok, failed).as_deref(), Some("shutdown-failed"));
        assert_eq!(named(ok, ok, ok), None);
    }

    fn assert_single_host_connection_structure() {
        // Everything before the unit-test module, including test-only
        // production helpers such as `map_journal_for_test`, is scanned.
        // This file's test module is `pub mod tests`, so its managed-mode
        // seams satisfy `clippy::redundant_pub_crate`; either form ends the
        // production source.
        let production = |source: &'static str| {
            source
                .split("\nmod tests {")
                .next()
                .and_then(|before| before.split("\npub mod tests {").next())
                .unwrap_or(source)
        };
        let coordinator = production(include_str!("local_fork_coordinator.rs"));
        let listener = production(include_str!("local_fork_listener.rs"));
        let service = production(include_str!("local_fork_service.rs"));
        for source in [coordinator, listener] {
            assert!(!source.contains("SqliteStore"));
            assert!(!source.contains("MemoryStore"));
        }
        // Only one-shot provisioning opens a store by path.
        assert_eq!(service.matches("SqliteStore::open").count(), 1);
    }

    /// Protected HTTP read and append on `timeline`, and `/health`, all
    /// available (never 503).
    async fn assert_http(gateway: &Gateway, timeline: TimelineId) -> TestResult {
        assert_eq!(read_status(gateway, timeline).await?, StatusCode::OK);
        assert_eq!(append_status(gateway, timeline).await?, StatusCode::CREATED);
        assert_eq!(health(gateway).await?, StatusCode::OK);
        Ok(())
    }

    #[tokio::test]
    async fn listener_writes_leave_http_protected_operations_available() -> TestResult {
        assert_single_host_connection_structure();
        let (world, mut parents) =
            provisioned_world(&["a4 frozen parent", "a4 unaffected parent"])?;
        parents.push(owned_root(&world, "a4 http timeline")?);
        let (_authority, composition) = freeze_first(&world, &parents)?;
        let (frozen, unaffected, timeline) = (parents[0], parents[1], parents[2]);
        let (gateway, listener) = start(&world, &composition)?;
        assert_http(&gateway, timeline).await?;
        assert_eq!(
            &request(&world.socket, &bind_payload(11), false)?[..10],
            &BIND_OK
        );
        assert_http(&gateway, timeline).await?;
        fork_result(&request(
            &world.socket,
            &fork_payload(12, unaffected)?,
            false,
        )?)?;
        wait_for_delivery_state(&world, 12, 3)?;
        assert_http(&gateway, timeline).await?;
        assert_eq!(
            request(&world.socket, &fork_payload(13, frozen)?, false)?,
            rejected(5)
        );
        assert_http(&gateway, timeline).await?;
        // Pending -> Uncertain, a failed response write, then Delivered.
        let uncertain = fork_payload(14, unaffected)?;
        disconnect_after_complete_request(&world.socket, &uncertain)?;
        wait_for_delivery_state(&world, 14, 2)?;
        assert_http(&gateway, timeline).await?;
        fork_result(&request(&world.socket, &uncertain, false)?)?;
        wait_for_delivery_state(&world, 14, 3)?;
        assert_http(&gateway, timeline).await?;
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    #[tokio::test]
    async fn exact_retry_returns_the_original_receipt_after_the_parent_is_frozen() -> TestResult {
        let (world, parents) = provisioned_world(&["a5 parent", "a5 other"])?;
        let authority = Arc::new(ForkTestAuthority::default());
        authority.scope(parents[0]);
        authority.track(parents[1]);
        let composition = test_composition(&authority)?;
        authorize_request(&world, &composition)?;
        let (gateway, listener) = start(&world, &composition)?;
        assert_eq!(
            &request(&world.socket, &bind_payload(15), false)?[..10],
            &BIND_OK
        );
        let payload = fork_payload(16, parents[0])?;
        let original = fork_result(&request(&world.socket, &payload, false)?)?;
        wait_for_delivery_state(&world, 16, 3)?;
        stop(&world, gateway, listener).await?;

        freeze_request(&world, &composition)?;
        let (gateway, listener) = start(&world, &composition)?;
        let before = graph_rows(&world)?;
        assert_eq!(
            fork_result(&request(&world.socket, &payload, false)?)?,
            original
        );
        assert_eq!(graph_rows(&world)?, before);
        assert_eq!(
            request(&world.socket, &fork_payload(17, parents[0])?, false)?,
            rejected(5)
        );
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    /// Start a listener over a Ready host with one authorized request, then
    /// fail the successor publication of a committed Fork: the response is
    /// code 6, the host is Poisoned, and `/health` is 503.
    async fn poisoned_listener() -> TestResult<(
        World,
        Vec<TimelineId>,
        Arc<ForkTestAuthority>,
        ErasureCoordinatorCompositionV1,
        (Gateway, LocalForkAdmissionListenerV1),
    )> {
        let (world, parents) = provisioned_world(&["poisoned parent", "poisoned other"])?;
        let authority = Arc::new(ForkTestAuthority::default());
        for parent in &parents {
            authority.track(*parent);
        }
        let composition = test_composition(&authority)?;
        authorize_request(&world, &composition)?;
        let (gateway, listener) = start(&world, &composition)?;
        assert_eq!(
            &request(&world.socket, &bind_payload(21), false)?[..10],
            &BIND_OK
        );
        authority.deny_topology.store(true, Ordering::Release);
        assert_eq!(
            request(&world.socket, &fork_payload(22, parents[0])?, false)?,
            rejected(6)
        );
        assert_eq!(delivery_state(&world, 22)?, Some(2));
        assert_eq!(
            gateway.erasure_status().await?,
            ErasureHostStatusV1::Poisoned
        );
        assert_eq!(health(&gateway).await?, StatusCode::SERVICE_UNAVAILABLE);
        Ok((world, parents, authority, composition, (gateway, listener)))
    }

    #[tokio::test]
    async fn publication_failure_is_uncertain_and_recovers_after_restart() -> TestResult {
        let (world, parents, authority, composition, (gateway, listener)) =
            poisoned_listener().await?;
        stop(&world, gateway, listener).await?;
        authority.deny_topology.store(false, Ordering::Release);
        let (gateway, listener) = start(&world, &composition)?;
        let payload = fork_payload(22, parents[0])?;
        let recovered = fork_result(&request(&world.socket, &payload, false)?)?;
        assert_eq!(read_status(&gateway, recovered.0).await?, StatusCode::OK);
        assert_eq!(
            fork_result(&request(&world.socket, &payload, false)?)?,
            recovered
        );
        assert_eq!(health(&gateway).await?, StatusCode::OK);
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    #[tokio::test]
    async fn production_listener_fails_new_forks_closed_without_an_erasure_gate() -> TestResult {
        let (world, parents, _authority, _composition, (gateway, listener)) =
            poisoned_listener().await?;
        let payload = fork_payload(23, parents[1])?;
        let before = graph_rows(&world)?;
        assert_eq!(request(&world.socket, &payload, false)?, rejected(5));
        assert_eq!(graph_rows(&world)?, before);
        assert_eq!(delivery_state(&world, 23)?, None);
        assert_eq!(request(&world.socket, &payload, false)?, rejected(5));
        assert_eq!(
            &request(&world.socket, &bind_payload(24), false)?[..10],
            &BIND_OK
        );
        let recovered = fork_result(&request(
            &world.socket,
            &fork_payload(22, parents[0])?,
            false,
        )?)?;
        assert_ne!(recovered.1, [0; 32]);
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    /// Forwards to the executor's journal, except that the execute command
    /// meets a worker blocked by a test gate and a saturated queue; the gate
    /// opens only after the bounded admission wait has refused it.
    struct SaturatedExecuteJournal {
        inner: Box<dyn LocalForkDeliveryJournalV1>,
        executor: StoreExecutor,
    }

    impl LocalForkDeliveryJournalV1 for SaturatedExecuteJournal {
        fn claim(
            &mut self,
            tuple: pos_store::ForkDeliveryTupleV1,
        ) -> ForkAdmissionSubmissionV1<pos_store::ForkDeliveryClaimOutcomeV1> {
            self.inner.claim(tuple)
        }

        fn cancel(
            &mut self,
            claim: pos_store::ForkDeliveryClaimV1,
        ) -> ForkAdmissionSubmissionV1<()> {
            self.inner.cancel(claim)
        }

        fn execute(
            &mut self,
            claim: pos_store::ForkDeliveryClaimV1,
            command: &pos_core::ForkAdmissionHostCommandV1,
        ) -> ForkAdmissionSubmissionV1<pos_store::ForkDeliveryExecutionV1> {
            // Saturate Fork execution while leaving POC1 Bind requests available.
            if command.validated_command_facts().fork_target().is_none() {
                return self.inner.execute(claim, command);
            }
            let Ok(release) = self.executor.block_worker_for_test() else {
                return Err(ForkAdmissionSubmissionErrorV1::Unavailable);
            };
            assert!(self.executor.saturate_for_test() > 0);
            let refused = self.inner.execute(claim, command);
            drop(release);
            refused
        }

        fn recover(
            &mut self,
            tuple: pos_store::ForkDeliveryTupleV1,
            proof: &pos_core::ForkAdmissionRecoveryProofV1,
            principal: pos_core::Hash,
        ) -> ForkAdmissionSubmissionV1<pos_core::ForkAdmissionOperationResultV1> {
            self.inner.recover(tuple, proof, principal)
        }

        fn mark(
            &mut self,
            claim: pos_store::ForkDeliveryClaimV1,
            mark: crate::executor::ForkDeliveryMarkV1,
        ) -> ForkAdmissionSubmissionV1<()> {
            self.inner.mark(claim, mark)
        }

        fn register(
            &mut self,
            child: TimelineId,
            admission_digest: pos_core::Hash,
        ) -> ForkAdmissionSubmissionV1<crate::executor::ForkClassifierRegistrationV1> {
            self.inner.register(child, admission_digest)
        }
    }

    #[tokio::test]
    async fn saturated_executor_answers_busy_without_journal_rows() -> TestResult {
        let (world, parents) = provisioned_world(&["a7 parent"])?;
        let (gateway, coordinator) = open_at(
            world.path()?,
            current_peer_managed()?,
            None,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        let executor = gateway.store.clone();
        let coordinator = coordinator.map_journal_for_test(|inner| {
            Box::new(SaturatedExecuteJournal {
                inner,
                executor: executor.clone(),
            })
        });
        let listener = start_listener(coordinator, &world.socket)?;
        assert_eq!(
            &request(&world.socket, &bind_payload(31), false)?[..10],
            &BIND_OK
        );
        let before = graph_rows(&world)?;
        assert_eq!(
            request(&world.socket, &fork_payload(32, parents[0])?, false)?,
            rejected(6)
        );
        assert_eq!(delivery_state(&world, 32)?, None);

        let release = executor
            .block_worker_for_test()
            .map_err(|error| format!("{error:?}"))?;
        assert!(executor.saturate_for_test() > 0);
        drop(executor);
        let saturated = request(&world.socket, &fork_payload(33, parents[0])?, false)?;
        drop(release);
        assert_eq!(saturated, rejected(6));
        assert_eq!(delivery_state(&world, 33)?, None);
        assert_eq!(graph_rows(&world)?, before);
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_completes_in_flight_requests_and_closed_submissions_are_code_five(
    ) -> TestResult {
        let (world, _) = provisioned_world(&[])?;
        let (gateway, listener) = start(&world, &ErasureCoordinatorCompositionV1::closed())?;
        let release = gateway
            .store
            .block_worker_for_test()
            .map_err(|error| format!("{error:?}"))?;
        let socket = world.socket.clone();
        let client = thread::spawn(move || request(&socket, &bind_payload(41), false));
        let deadline = Instant::now() + Duration::from_secs(5);
        while gateway.store.admitted_for_test() < 2 {
            assert!(
                Instant::now() < deadline,
                "the in-flight claim was not queued"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let stopping = tokio::spawn(listener.stop());
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(release);
        let answered = client
            .join()
            .map_err(|_| io::Error::other("in-flight client panicked"))??;
        assert_eq!(&answered[..10], &BIND_OK);
        stopping.await??;
        assert!(!world.socket.exists());
        assert_eq!(delivery_state(&world, 41)?, Some(3));
        gateway.shutdown().await?;

        let (gateway, listener) = start(&world, &ErasureCoordinatorCompositionV1::closed())?;
        gateway.shutdown().await?;
        let before = graph_rows(&world)?;
        assert_eq!(
            request(&world.socket, &bind_payload(42), false)?,
            rejected(5)
        );
        assert_eq!(graph_rows(&world)?, before);
        assert_eq!(delivery_state(&world, 42)?, None);
        listener.stop().await?;
        assert!(!world.socket.exists());
        Ok(())
    }

    fn authority_rows(world: &World) -> rusqlite::Result<Vec<Vec<u8>>> {
        let connection = rusqlite::Connection::open(&world.database)?;
        let mut statement = connection.prepare("SELECT * FROM fork_admission_authority")?;
        let columns = statement.column_count();
        let rows = statement.query_map([], |row| {
            (0..columns)
                .map(|column| {
                    row.get_ref(column)
                        .map(|value| format!("{value:?}").into_bytes())
                })
                .collect::<rusqlite::Result<Vec<_>>>()
                .map(|values| values.concat())
        })?;
        rows.collect()
    }

    #[tokio::test]
    async fn startup_fails_closed_before_any_bind() -> TestResult {
        let closed = ErasureCoordinatorCompositionV1::closed();
        let (world, parents) = provisioned_world(&["a9 parent"])?;
        let authority = Arc::new(ForkTestAuthority::default());
        authority.track(parents[0]);
        authorize_request(&world, &test_composition(&authority)?)?;
        let authority_before = authority_rows(&world)?;
        let graph_before = graph_rows(&world)?;
        assert!(open_at(world.path()?, current_peer_managed()?, None, &closed).is_err());
        assert_eq!(authority_rows(&world)?, authority_before);
        assert_eq!(graph_rows(&world)?, graph_before);

        let unopenable = world
            .runtime
            .path()
            .to_str()
            .ok_or("runtime path is not UTF-8")?;
        assert!(open_at(unopenable, current_peer_managed()?, None, &closed).is_err());

        let unprovisioned = unprovisioned_world()?;
        assert!(open_at(
            unprovisioned.path()?,
            current_peer_managed()?,
            None,
            &closed
        )
        .is_err());
        assert_eq!(
            row_count(&unprovisioned, "SELECT COUNT(*) FROM timelines")?,
            0
        );
        assert_eq!(
            row_count(&unprovisioned, "SELECT COUNT(*) FROM fork_delivery_journal")?,
            0
        );

        let (corrupt, _) = provisioned_world(&[])?;
        let connection = rusqlite::Connection::open(&corrupt.database)?;
        connection.execute_batch("PRAGMA ignore_check_constraints = ON")?;
        connection.execute(
            "INSERT INTO fork_delivery_journal (host_request_id, kind, operation_id, state, owner_fence) VALUES (?1, 1, ?2, 0, 1)",
            params![[51_u8; 32].as_slice(), [52_u8; 32].as_slice()],
        )?;
        drop(connection);
        assert!(open_at(corrupt.path()?, current_peer_managed()?, None, &closed).is_err());
        assert_eq!(delivery_state(&corrupt, 52)?, Some(0));
        for failed in [&world, &unprovisioned, &corrupt] {
            assert!(!failed.socket.exists());
        }
        Ok(())
    }

    fn row_count(world: &World, query: &str) -> rusqlite::Result<i64> {
        rusqlite::Connection::open(&world.database)?.query_row(query, [], |row| row.get(0))
    }

    #[test]
    fn provisioning_is_an_offline_writer_of_a_bound_store() -> TestResult {
        let world = unprovisioned_world()?;
        let credentials = protected_credential_directory(world.runtime.path())?;
        protected_credentials(&credentials, [7; 32], [8; 32])?;
        assert!(provision_local_fork_admission_authority(world.path()?, &credentials).is_err());
        assert!(authority_rows(&world)?.is_empty());
        bind_world(&world)?;
        let migrating = GatewayModeStoreLockV1::exclusive(world.path()?)?;
        assert!(provision_local_fork_admission_authority(world.path()?, &credentials).is_err());
        drop(migrating);
        provision_local_fork_admission_authority(world.path()?, &credentials)?;
        assert!(!authority_rows(&world)?.is_empty());
        Ok(())
    }

    #[test]
    fn provision_rejects_missing_protected_credentials() -> TestResult {
        let directory = tempfile::tempdir()?;
        let database = directory.path().join("gateway.db");
        let credentials = directory.path().join("missing-credentials");
        assert!(provision_local_fork_admission_authority(
            &database.display().to_string(),
            &credentials,
        )
        .is_err());
        assert!(!database.exists());
        Ok(())
    }

    #[test]
    fn provision_rejects_missing_or_swapped_credential_files_before_database_open() -> TestResult {
        let directory = tempfile::tempdir()?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        let database = directory.path().join("gateway.db");

        let service_uid = rustix::process::geteuid().as_raw();
        let (auth_credential, host_credential) =
            test_credential_bytes_for_service(service_uid, [7; 32], [8; 32])?;
        protected_credential_file(
            directory.path(),
            "pigloros.fork-admission-auth",
            &host_credential,
        )?;
        assert!(provision_local_fork_admission_authority(
            &database.display().to_string(),
            directory.path(),
        )
        .is_err());
        assert!(!database.exists());

        protected_credential_file(
            directory.path(),
            "pigloros.fork-admission-host-signer",
            &auth_credential,
        )?;
        assert!(provision_local_fork_admission_authority(
            &database.display().to_string(),
            directory.path(),
        )
        .is_err());
        assert!(!database.exists());
        Ok(())
    }

    /// The managed serve sequence of `main`, on the test world's paths.
    async fn serve_for_test(
        world: &World,
        credentials: &Path,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), ServeError> {
        serve_composed_for_test(
            world,
            credentials,
            fork_composition(&world.socket),
            shutdown,
        )
        .await
    }

    async fn serve_composed_for_test(
        world: &World,
        credentials: &Path,
        composition: GatewayServeCompositionV1,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), ServeError> {
        serve_managed_local_fork_admission(
            ManagedLocalForkAdmissionV1 {
                sqlite_path: world.path()?,
                credential_directory: credentials,
                profile: GatewayModeProfileIdV1::Local,
                composition,
                owntracks_owner_key: None,
                ledger: LedgerConfig::new(None, false),
                local_erasure_trust_state: None,
                registration: PositiveRegistrationV1::Refused,
                resident_second_place: None,
                require_export_signer: false,
                segment_rollover: SegmentRolloverV1::Active,
            },
            shutdown,
        )
        .await
    }

    #[tokio::test]
    async fn serve_rejects_missing_credentials_and_uninitialized_or_mismatched_authority(
    ) -> TestResult {
        let world = unprovisioned_world()?;
        let missing = world.runtime.path().join("missing-credentials");
        assert!(serve_for_test(&world, &missing, async {}).await.is_err());
        assert!(!world.database.exists());
        assert!(!world.socket.exists());

        let credentials = protected_credential_directory(world.runtime.path())?;
        let profile = profile_bytes(&[7])?;
        managed_credentials(&credentials, ([7; 32], [8; 32]), &profile)?;
        assert!(serve_for_test(&world, &credentials, async {})
            .await
            .is_err());
        assert!(!world.socket.exists());

        // FCP1 is not a provisioning input: the provisioner accepts only the
        // two key credentials.
        assert!(provision_local_fork_admission_authority(world.path()?, &credentials).is_err());
        fs::remove_file(credentials.join(CLASSIFIER_PROFILE_CREDENTIAL_NAME))?;
        provision_local_fork_admission_authority(world.path()?, &credentials)?;
        install_profile(&credentials, &profile)?;
        for (adapter, host) in [([9; 32], [8; 32]), ([7; 32], [9; 32])] {
            protected_credentials(&credentials, adapter, host)?;
            assert!(serve_for_test(&world, &credentials, async {})
                .await
                .is_err());
            assert!(!world.socket.exists());
        }
        Ok(())
    }

    /// The managed deployment opens one provisioned database for the HTTP
    /// Gateway and the listener, binds the socket last, and unlinks it on
    /// shutdown.
    #[tokio::test]
    async fn managed_fork_listener_and_gateway_open_one_provisioned_database() -> TestResult {
        let world = unprovisioned_world()?;
        let credentials = protected_credential_directory(world.runtime.path())?;
        protected_credentials(&credentials, [7; 32], [8; 32])?;
        bind_world(&world)?;
        provision_local_fork_admission_authority(world.path()?, &credentials)?;
        install_profile(&credentials, &profile_bytes(&[7])?)?;
        let socket = world.socket.clone();
        serve_for_test(&world, &credentials, async move {
            assert!(socket.exists());
        })
        .await?;
        assert!(!world.socket.exists());
        Ok(())
    }

    /// With `--require-export-signer`, the managed serve starts only with the
    /// export key that the credential directory holds beside the others.
    #[tokio::test]
    async fn the_managed_serve_requires_the_registered_export_key() -> TestResult {
        let world = unprovisioned_world()?;
        let credentials = protected_credential_directory(world.runtime.path())?;
        protected_credentials(&credentials, [7; 32], [8; 32])?;
        bind_world(&world)?;
        provision_local_fork_admission_authority(world.path()?, &credentials)?;
        install_profile(&credentials, &profile_bytes(&[7])?)?;
        let sqlite_path = world.path()?;
        let requiring = || {
            serve_managed_local_fork_admission(
                ManagedLocalForkAdmissionV1 {
                    sqlite_path,
                    credential_directory: &credentials,
                    profile: GatewayModeProfileIdV1::Local,
                    composition: fork_composition(&world.socket),
                    owntracks_owner_key: None,
                    ledger: LedgerConfig::new(None, false),
                    local_erasure_trust_state: None,
                    registration: PositiveRegistrationV1::Refused,
                    resident_second_place: None,
                    require_export_signer: true,
                    segment_rollover: SegmentRolloverV1::Active,
                },
                async {},
            )
        };
        let refused = requiring().await.err().ok_or("served without its key")?;
        assert_eq!(
            refused.to_string(),
            "the export signer credential is unavailable or invalid"
        );
        let mut seed = [0_u8; 32];
        rand::RngExt::fill(&mut rand::rng(), &mut seed);
        protected_credential_file(
            &credentials,
            pos_local_erasure_loader::GATEWAY_EXPORT_SIGNER_CREDENTIAL_NAME,
            &seed,
        )?;
        let refused = requiring()
            .await
            .err()
            .ok_or("served an unregistered key")?;
        assert!(refused.to_string().contains("no active export signing key"));
        assert!(!world.socket.exists());
        crate::export_signer::provision_export_signer(sqlite_path, &credentials)?;
        requiring().await?;
        // The credential may stay in the directory of a serve without the flag.
        serve_for_test(&world, &credentials, async {}).await?;
        Ok(())
    }

    /// The status line `GET /v1/ledger` answers at `addr` to `host`.
    fn ledger_status(addr: SocketAddr, host: &str) -> io::Result<String> {
        let mut stream = std::net::TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        write!(
            stream,
            "GET /v1/ledger HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        Ok(response.lines().next().unwrap_or_default().to_owned())
    }

    #[tokio::test]
    async fn the_managed_listener_answers_the_names_the_composition_lists() -> TestResult {
        let world = unprovisioned_world()?;
        let credentials = protected_credential_directory(world.runtime.path())?;
        protected_credentials(&credentials, [7; 32], [8; 32])?;
        bind_world(&world)?;
        provision_local_fork_admission_authority(world.path()?, &credentials)?;
        install_profile(&credentials, &profile_bytes(&[7])?)?;
        let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let mut composition = fork_composition(&world.socket);
        composition.tcp_addr = addr;
        composition.listed_hosts = std::iter::once("town.lan".parse()?).collect();
        let (answered, answers) = std::sync::mpsc::channel();
        // The listener is bound before the shutdown signal is first polled.
        serve_composed_for_test(&world, &credentials, composition, async move {
            let statuses = tokio::task::spawn_blocking(move || {
                ["town.lan", "other.lan"].map(|host| ledger_status(addr, host).ok())
            })
            .await;
            answered.send(statuses.ok()).ok();
        })
        .await?;
        assert_eq!(
            answers.recv()?,
            Some(
                ["HTTP/1.1 200 OK", "HTTP/1.1 403 Forbidden"].map(|status| Some(status.to_owned()))
            )
        );
        Ok(())
    }

    /// The Gateway the managed serve opens holds the export key of that serve.
    #[tokio::test]
    async fn the_managed_gateway_holds_the_export_key_of_its_serve() -> TestResult {
        let (world, _) = provisioned_world(&[])?;
        let mode = crate::mode_profile::test_binding_of(
            GatewayModeProfileIdV1::Local,
            fork_composition(&world.socket),
        );
        let host = open_recovered_erasure_host(
            StoreConfig::Sqlite {
                path: world.path()?.to_owned(),
            },
            GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        let mut host = crate::mode_profile::test_attach_host(host, &mode);
        let signer = serve_export_signer(&mut host, true, None)?.ok_or("no export key")?;
        let identity = signer.identity();
        let (gateway, coordinator) = open_signing(
            host,
            current_peer_managed()?,
            None,
            &mode,
            (PositiveRegistrationV1::Refused, Some(signer)),
        )?;
        assert_eq!(
            gateway.export_signer().map(ExportSignerV1::identity),
            Some(identity)
        );
        drop(coordinator);
        gateway.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn a_cross_process_migration_stops_the_fork_listener() -> TestResult {
        use pos_core::{
            GatewayModeBindingHostV1, GatewayModeBindingPortV1 as _, GatewayModeProfileRefV1,
        };
        let (world, _) = provisioned_world(&[])?;
        let mode = crate::mode_profile::test_binding_of(
            GatewayModeProfileIdV1::Local,
            fork_composition(&world.socket),
        );
        let host = open_recovered_erasure_host(
            StoreConfig::Sqlite {
                path: world.path()?.to_owned(),
            },
            GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        let started = open_with_credentials(
            crate::mode_profile::test_attach_host(host, &mode),
            current_peer_managed()?,
            None,
            &mode,
            (PositiveRegistrationV1::Refused, std::convert::identity),
        )?;
        let path = world.path()?.to_owned();
        let socket = world.socket.clone();
        let client = async move {
            until_listening(&socket).await;
            let mut other_process = SqliteStore::open(&path)?;
            let local = other_process
                .load_mode_binding()?
                .ok_or("the serve bound the store")?;
            let air_gapped =
                GatewayModeProfileRefV1::try_new("gateway-mode-air-gapped-v1", [0x45; 32])?;
            other_process.migrate_mode(
                GatewayModeBindingHostV1::new()
                    .authorize_migration(local.profile().clone(), air_gapped)?,
            )?;
            drop(other_process);
            let response =
                tokio::task::spawn_blocking(move || request(&socket, &bind_payload(81), false))
                    .await??;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(response)
        };
        let serve = serve_started(
            started,
            &mode,
            std::future::pending(),
            (LedgerView::default(), LedgerWriteMode::Disabled),
            LocalErasureStartV1::default(),
        );
        tokio::pin!(serve);
        let response = tokio::select! {
            served = &mut serve => {
                return Err(format!("the serve ended before the client: {served:?}").into());
            }
            response = tokio::time::timeout(Duration::from_secs(30), client) => {
                response.map_err(|_| "the listener never answered")??
            }
        };
        assert_eq!(response, rejected(8));
        let served = tokio::time::timeout(Duration::from_secs(40), serve)
            .await
            .map_err(|_| "the stale signal never ended the serve loop")?;
        assert_eq!(
            served.err().map(|error| error.to_string()).as_deref(),
            Some("gateway mode binding is stale")
        );
        assert!(!world.socket.exists());
        assert_eq!(
            row_count(&world, "SELECT COUNT(*) FROM fork_admission_operations")?,
            0
        );
        Ok(())
    }

    fn fork_gateway_of(world: &World) -> TestResult<Gateway> {
        let started = open_at(
            world.path()?,
            current_peer_managed()?,
            None,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        Ok(started.0)
    }

    async fn fork_gateway_read_outcomes(gateway: &Gateway, timeline: TimelineId) -> (bool, bool) {
        let served = gateway.store.projection_head(timeline, false).await.is_ok();
        gateway
            .consent_authority
            .quarantine(pos_core::ConsentQuarantineCauseV1::Unknown);
        let refused = matches!(
            gateway.store.projection_head(timeline, false).await,
            Err(crate::executor::StoreExecutorError::Store(
                pos_core::CoreError::ConsentAuthority(_)
            ))
        );
        (served, refused)
    }

    #[tokio::test]
    async fn the_fork_admission_gateway_reads_inside_the_consent_snapshot() -> TestResult {
        let (world, timelines) = provisioned_world(&["parent"])?;
        let gateway = fork_gateway_of(&world)?;
        let timeline = timelines[0];
        assert_eq!(
            fork_gateway_read_outcomes(&gateway, timeline).await,
            (true, true)
        );
        Ok(())
    }

    #[tokio::test]
    async fn bind_failures_stop_what_was_started() -> TestResult {
        let (world, _) = provisioned_world(&[])?;
        let occupied = std::net::TcpListener::bind("127.0.0.1:0")?;
        let started = open_at(
            world.path()?,
            current_peer_managed()?,
            None,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        let gateway = started.0.clone();
        let ledger = (LedgerView::default(), LedgerWriteMode::Disabled);
        let mut occupied_tcp = fork_composition(&world.socket);
        occupied_tcp.tcp_addr = occupied.local_addr()?;
        let mode =
            crate::mode_profile::test_binding_of(GatewayModeProfileIdV1::Local, occupied_tcp);
        assert!(serve_started(
            started,
            &mode,
            async {},
            ledger,
            LocalErasureStartV1::default()
        )
        .await
        .is_err());
        assert!(!gateway.is_ready());
        drop(gateway);
        assert!(!world.socket.exists());

        // A binding without a Fork-admission socket never binds a listener.
        let started = open_at(
            world.path()?,
            current_peer_managed()?,
            None,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        let gateway = started.0.clone();
        let ledger = (LedgerView::default(), LedgerWriteMode::Disabled);
        assert!(serve_started(
            started,
            &test_mode(),
            async {},
            ledger,
            LocalErasureStartV1::default(),
        )
        .await
        .is_err());
        assert!(!gateway.is_ready());
        drop(gateway);
        assert!(!world.socket.exists());

        fs::set_permissions(world.runtime.path(), fs::Permissions::from_mode(0o777))?;
        let started = open_at(
            world.path()?,
            current_peer_managed()?,
            None,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        let gateway = started.0.clone();
        let ledger = (LedgerView::default(), LedgerWriteMode::Disabled);
        let mode = crate::mode_profile::test_binding_of(
            GatewayModeProfileIdV1::Local,
            fork_composition(&world.socket),
        );
        assert!(serve_started(
            started,
            &mode,
            async {},
            ledger,
            LocalErasureStartV1::default()
        )
        .await
        .is_err());
        assert!(!gateway.is_ready());
        drop(gateway);
        assert!(!world.socket.exists());
        Ok(())
    }

    #[tokio::test]
    async fn owntracks_deployments_share_the_one_gateway_host() -> TestResult {
        let (world, _) = provisioned_world(&[])?;
        let owner_key_path = world.runtime.path().join("owner.key");
        crate::owntracks::create_or_load_owner_key(&owner_key_path)?;
        let owner_key = OwnTracksOwnerKey::load(&owner_key_path)?;
        let (gateway, coordinator) = open_at(
            world.path()?,
            current_peer_managed()?,
            Some(&owner_key),
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        let listener = start_listener(coordinator, &world.socket)?;
        assert_eq!(
            &request(&world.socket, &bind_payload(61), false)?[..10],
            &BIND_OK
        );
        assert_eq!(health(&gateway).await?, StatusCode::OK);
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    #[tokio::test]
    async fn listener_retains_post_commit_disconnect_as_uncertain_for_same_principal_retry(
    ) -> TestResult {
        let (world, _) = provisioned_world(&[])?;
        let (gateway, listener) = start(&world, &ErasureCoordinatorCompositionV1::closed())?;
        let payload = bind_payload(1);
        disconnect_after_complete_request(&world.socket, &payload)?;
        wait_for_delivery_state(&world, 1, 2)?;
        assert_eq!(&request(&world.socket, &payload, false)?[..10], &BIND_OK);
        wait_for_delivery_state(&world, 1, 3)?;
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    #[tokio::test]
    async fn listener_accepts_fragmented_frames_and_refuses_unclosed_or_trailing_input(
    ) -> TestResult {
        let (world, _) = provisioned_world(&[])?;
        let (gateway, listener) = start(&world, &ErasureCoordinatorCompositionV1::closed())?;
        assert_eq!(
            &request(&world.socket, &bind_payload(2), true)?[..10],
            &BIND_OK
        );
        request_without_half_close(&world.socket, &bind_payload(3))?;
        trailing_byte_request(&world.socket, &bind_payload(4))?;
        // The first Bind already owns this Principal; a later distinct Bind
        // resolves to that binding, and the listener still answers after a
        // bad frame.
        assert_eq!(
            &request(&world.socket, &bind_payload(4), false)?[..10],
            &BIND_OK
        );
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    #[tokio::test]
    async fn listener_rejects_a_fork_before_principal_ownership_is_bound() -> TestResult {
        let (world, parents) = provisioned_world(&["unbound Fork parent"])?;
        let (gateway, listener) = start(&world, &ErasureCoordinatorCompositionV1::closed())?;
        // An unbound Principal is rejected as an invalid request.
        assert_eq!(
            request(&world.socket, &fork_payload(6, parents[0])?, false)?,
            rejected(7)
        );
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    #[tokio::test]
    async fn stopped_listener_without_worker_is_a_noop() -> TestResult {
        let listener = LocalForkAdmissionListenerV1 {
            stopping: Arc::new(AtomicBool::new(false)),
            worker: None,
            socket_path: None,
        };
        listener.stop().await?;
        Ok(())
    }

    /// A worker wedged on a started command cannot hang shutdown: the join is
    /// bounded, the socket pathname is still unlinked, and the stop reports
    /// `TimedOut`.
    #[tokio::test]
    async fn stopped_listener_bounds_the_join_of_a_wedged_worker() -> TestResult {
        let world = unprovisioned_world()?;
        fs::write(&world.socket, [])?;
        let (release, wedged) = std::sync::mpsc::channel::<()>();
        let listener = LocalForkAdmissionListenerV1 {
            stopping: Arc::new(AtomicBool::new(false)),
            worker: Some(thread::spawn(move || {
                let _released = wedged.recv();
            })),
            socket_path: Some(world.socket.clone()),
        };
        let stopped = listener.stop_within(Duration::from_millis(50)).await;
        assert_eq!(
            stopped.err().map(|error| error.kind()),
            Some(io::ErrorKind::TimedOut)
        );
        assert!(!world.socket.exists());
        drop(release);
        Ok(())
    }

    #[tokio::test]
    async fn stopped_listener_reports_a_panicked_worker() {
        let listener = LocalForkAdmissionListenerV1 {
            stopping: Arc::new(AtomicBool::new(false)),
            worker: Some(thread::spawn(|| {
                std::panic::resume_unwind(Box::new("test worker panic"))
            })),
            socket_path: None,
        };
        assert!(listener.stop().await.is_err());
    }

    fn classifier_rows(world: &World) -> rusqlite::Result<[i64; 2]> {
        Ok([
            row_count(world, "SELECT COUNT(*) FROM fork_classifier_sources")?,
            row_count(world, "SELECT COUNT(*) FROM fork_classifier_registrations")?,
        ])
    }

    fn start_profiled(
        world: &World,
        descriptors: &[u8],
    ) -> TestResult<(Gateway, LocalForkAdmissionListenerV1)> {
        let (gateway, coordinator) = open_at(
            world.path()?,
            (current_peer_credentials()?, profile_from(descriptors)?),
            None,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        let listener = start_listener(coordinator, &world.socket)?;
        Ok((gateway, listener))
    }

    /// The executor registers the FCS1 row that the committed FAR1 selects.
    /// A Fork whose descriptor has no row is held at code 6 and stays
    /// Uncertain, never rejected; a restart whose FCP1 adds the row recovers
    /// and registers it; a later FCP1 without that durable row fails the
    /// read-only preflight before any bind.
    #[tokio::test]
    async fn listener_registers_the_profile_selected_classifier_across_restarts() -> TestResult {
        let (world, parents) = provisioned_world(&["classified parent"])?;
        let payload = fork_payload(6, parents[0])?;

        let (gateway, listener) = start_profiled(&world, &[9])?;
        assert_eq!(
            &request(&world.socket, &bind_payload(5), false)?[..10],
            &BIND_OK
        );
        for _ in 0..2 {
            assert_eq!(request(&world.socket, &payload, false)?, rejected(6));
        }
        assert_eq!(delivery_state(&world, 6)?, Some(2));
        assert_eq!(graph_rows(&world)?[1], 1);
        assert_eq!(classifier_rows(&world)?, [0, 0]);
        stop(&world, gateway, listener).await?;

        let (gateway, listener) = start_profiled(&world, &[7, 9])?;
        let first = fork_result(&request(&world.socket, &payload, false)?)?;
        wait_for_delivery_state(&world, 6, 3)?;
        assert_eq!(classifier_rows(&world)?, [1, 1]);
        assert_eq!(
            fork_result(&request(&world.socket, &payload, false)?)?,
            first
        );
        assert_eq!(classifier_rows(&world)?, [1, 1]);
        stop(&world, gateway, listener).await?;

        let authority_before = authority_rows(&world)?;
        assert!(open_at(
            world.path()?,
            (current_peer_credentials()?, profile_from(&[9])?),
            None,
            &ErasureCoordinatorCompositionV1::closed(),
        )
        .is_err());
        assert_eq!(authority_rows(&world)?, authority_before);
        assert!(!world.socket.exists());

        let (gateway, listener) = start_profiled(&world, &[7])?;
        assert_eq!(
            fork_result(&request(&world.socket, &payload, false)?)?,
            first
        );
        assert_eq!(classifier_rows(&world)?, [1, 1]);
        stop(&world, gateway, listener).await?;
        Ok(())
    }

    #[test]
    fn preflight_failures_map_to_retryable_or_invalid_activation() {
        for (error, expected) in [
            (
                ForkEventAuthorityErrorV1::StorageIndeterminate,
                LocalForkAuthenticationErrorV1::CredentialUnavailable,
            ),
            (
                ForkEventAuthorityErrorV1::CorruptAuthority,
                LocalForkAuthenticationErrorV1::CredentialInvalid,
            ),
            (
                ForkEventAuthorityErrorV1::Conflict,
                LocalForkAuthenticationErrorV1::CredentialInvalid,
            ),
        ] {
            assert_eq!(preflight_error(error), expected);
        }
    }

    /// A Ledger source that can't be read refuses the serve before the socket
    /// is bound.
    #[tokio::test]
    async fn serve_refuses_a_ledger_source_that_cannot_be_read() -> TestResult {
        let world = unprovisioned_world()?;
        let credentials = protected_credential_directory(world.runtime.path())?;
        protected_credentials(&credentials, [7; 32], [8; 32])?;
        bind_world(&world)?;
        provision_local_fork_admission_authority(world.path()?, &credentials)?;
        install_profile(&credentials, &profile_bytes(&[7])?)?;
        let ledger = world.runtime.path().join("no-ledger");
        let refused = serve_managed_local_fork_admission(
            ManagedLocalForkAdmissionV1 {
                sqlite_path: world.path()?,
                credential_directory: &credentials,
                profile: GatewayModeProfileIdV1::Local,
                composition: fork_composition(&world.socket),
                owntracks_owner_key: None,
                ledger: LedgerConfig::new(Some(ledger), false),
                local_erasure_trust_state: None,
                registration: PositiveRegistrationV1::Refused,
                resident_second_place: None,
                require_export_signer: false,
                segment_rollover: SegmentRolloverV1::Active,
            },
            async {},
        )
        .await
        .err()
        .ok_or("served without its ledger")?;
        assert!(refused.is::<pos_plugin_ledger::LedgerError>(), "{refused}");
        assert!(!world.socket.exists());
        Ok(())
    }

    /// The managed serve sequence of `main` with `--require-local-erasure`,
    /// on the test world's paths.
    async fn serve_with_local_erasure_for_test(
        world: &World,
        credentials: &Path,
        trust_state: &Path,
    ) -> Result<(), ServeError> {
        serve_managed_local_fork_admission(
            ManagedLocalForkAdmissionV1 {
                sqlite_path: world.path()?,
                credential_directory: credentials,
                profile: GatewayModeProfileIdV1::Local,
                composition: fork_composition(&world.socket),
                owntracks_owner_key: None,
                ledger: LedgerConfig::new(None, false),
                local_erasure_trust_state: Some(trust_state),
                registration: PositiveRegistrationV1::Refused,
                resident_second_place: None,
                require_export_signer: false,
                segment_rollover: SegmentRolloverV1::Active,
            },
            async {},
        )
        .await
    }

    /// With `--require-local-erasure`, the systemd credential directory holds
    /// both the Fork-admission and Local erasure credentials. Missing or
    /// invalid erasure credentials refuse startup before the database opens.
    /// The loader checks the release trust credential before the signer.
    #[tokio::test]
    async fn serve_with_local_erasure_reads_both_credential_sets_before_database_open() -> TestResult
    {
        let world = unprovisioned_world()?;
        let profile = profile_bytes(&[7])?;
        let trust_state = world.runtime.path().join("trust-state.db");
        let fork_only = world.runtime.path().join("fork-only");
        fs::create_dir(&fork_only)?;
        fs::set_permissions(&fork_only, fs::Permissions::from_mode(0o700))?;
        managed_credentials(&fork_only, ([7; 32], [8; 32]), &profile)?;
        let refused = serve_with_local_erasure_for_test(&world, &fork_only, &trust_state)
            .await
            .err()
            .ok_or("served without the erasure credentials")?;
        assert_eq!(refused.to_string(), "fork admission credential invalid");

        let both = world.runtime.path().join("both");
        fs::create_dir(&both)?;
        fs::set_permissions(&both, fs::Permissions::from_mode(0o700))?;
        managed_credentials(&both, ([7; 32], [8; 32]), &profile)?;
        for name in LOCAL_ERASURE_SERVE_CREDENTIAL_NAMES {
            protected_credential_file(&both, name, b"not a credential")?;
        }
        let refused = serve_with_local_erasure_for_test(&world, &both, &trust_state)
            .await
            .err()
            .ok_or("served with invalid erasure credentials")?;
        assert_eq!(
            refused.to_string(),
            "the release trust credential is invalid"
        );
        assert!(!world.database.exists());
        Ok(())
    }

    /// One named managed-credential fixture writer.
    type CredentialCase<'a> = (&'a str, &'a dyn Fn(&Path) -> io::Result<()>);

    /// Write the managed set, then leave one credential writable (mode 0600).
    fn writable(directory: &Path, name: &str, profile: &[u8]) -> io::Result<()> {
        managed_credentials(directory, ([7; 32], [8; 32]), profile)?;
        fs::set_permissions(directory.join(name), fs::Permissions::from_mode(0o600))
    }

    /// Missing, extra, renamed, unreadable, oversized, or malformed managed
    /// credentials fail before the database is opened or created and before
    /// any listener binds.
    #[tokio::test]
    async fn serve_rejects_each_invalid_managed_credential_set_before_database_open() -> TestResult
    {
        let world = unprovisioned_world()?;
        let profile = profile_bytes(&[7])?;
        let cases: [CredentialCase<'_>; 9] = [
            ("missing-profile", &|path| {
                protected_credentials(path, [7; 32], [8; 32])
            }),
            ("extra", &|path| {
                managed_credentials(path, ([7; 32], [8; 32]), &profile)?;
                protected_credential_file(path, "pigloros.extra", b"x")
            }),
            ("renamed", &|path| {
                protected_credentials(path, [7; 32], [8; 32])?;
                protected_credential_file(path, "pigloros.fork-classifier-profiles", &profile)
            }),
            ("malformed", &|path| {
                managed_credentials(path, ([7; 32], [8; 32]), b"FCP1")
            }),
            ("oversized", &|path| {
                managed_credentials(
                    path,
                    ([7; 32], [8; 32]),
                    &vec![0; MAX_CLASSIFIER_PROFILE_BYTES + 1],
                )
            }),
            ("reused-seed", &|path| {
                managed_credentials(path, ([7; 32], [7; 32]), &profile)
            }),
            ("writable-auth", &|path| {
                writable(path, "pigloros.fork-admission-auth", &profile)
            }),
            ("writable-host", &|path| {
                writable(path, "pigloros.fork-admission-host-signer", &profile)
            }),
            ("writable-profile", &|path| {
                writable(path, CLASSIFIER_PROFILE_CREDENTIAL_NAME, &profile)
            }),
        ];
        for (name, write) in cases {
            let credentials = world.runtime.path().join(name);
            fs::create_dir(&credentials)?;
            fs::set_permissions(&credentials, fs::Permissions::from_mode(0o700))?;
            write(credentials.as_path())?;
            assert!(
                serve_for_test(&world, &credentials, async {})
                    .await
                    .is_err(),
                "{name} must fail closed"
            );
            assert!(
                !world.database.exists(),
                "{name} must not open the database"
            );
            assert!(!world.socket.exists(), "{name} must not bind the listener");
        }
        Ok(())
    }
}
