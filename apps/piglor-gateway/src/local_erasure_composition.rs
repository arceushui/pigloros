//! The serve composition of the Local erasure authority (ADR-136 §4a and
//! §5; #1448, owner decisions D1, D2, D7, D9 and D17 of 2026-11-18 on
//! #1413).
//!
//! `serve --require-local-erasure` reads four credentials from the serve
//! unit's credential directory, `/run/credentials/piglor-gateway.service`:
//!
//! - [`LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME`]: the installed ELB1 bytes,
//!   as `provision-local-erasure` wrote them;
//! - [`LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME`]: the ELB1S bytes the
//!   holder of the `erasure-bundle/` TPS1 root signed offline;
//! - [`LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME`]: the role-2 signer's 32-byte
//!   Ed25519 seed, the key the bundle pins;
//! - [`RELEASE_TRUST_CREDENTIAL_NAME`]: the deployment release anchor.
//!
//! The directory holds exactly these, plus the three Fork-admission
//! credentials when the deployment also requires the Local Fork authority.
//! Both serve modes load the installed TPS1 through the shared deployment
//! trust loader ([`pos_local_erasure_loader::deployment_trust`]); an
//! Air-Gapped deployment seeds the same trust state store with its bundled
//! genesis TPS1.
//!
//! Composition runs under the store's shared mode lock, before the erasure
//! host opens: the shared loader
//! ([`pos_local_erasure_loader::composition::compose_local_erasure`]) reads
//! the Local Principal's registry digest from the raw store and calls
//! [`ErasureCoordinatorCompositionV1::local`] with this binary's executor
//! binding; the key-less roots compose the same authority with none
//! ([`pos_local_erasure_loader::LocalErasureRecoveryV1`]). Any credential,
//! trust, store or bundle error
//! refuses startup with a payload-free [`LocalErasureServeErrorV1`]; the
//! Gateway never falls back to the closed composition when the flag is
//! given (D9). Without the flag every serve composes
//! [`ErasureCoordinatorCompositionV1::closed`].
//!
//! Once the host is recovered and bound, [`LocalErasureServeV1::start`]
//! runs the startup sweep ([`LocalErasureDriverV1::sweep`]) once; a skipped
//! sweep never fails startup. [`LocalErasureDriverTaskV1`] then drives the
//! lifecycle: once at startup, on every [`LOCAL_ERASURE_DRIVER_TICK`], and
//! whenever [`LocalErasureTriggerV1::admitted`] reports a new admission:
//! the spawned task hands its trigger to the Gateway, whose
//! `requestErasure` route calls it after every `202`. Each wake submits one driver step per store
//! command until no request has a step due, so every other Gateway command
//! interleaves between two steps, and logs the driver's state when a wake
//! starts or stops leaving requests deferred.
//! A step that purges the local replica runs `VACUUM` inside its one
//! command and holds every other Gateway command for its duration.
//!
//! A host with resident keys starts them on the bound host
//! ([`LocalErasureServeV1::hold_resident_keys`]), and their upkeep runs beside
//! the driver. So does the connection with the inference service, which holds
//! the provenance keys: a serve without this authority makes none.

use std::{
    collections::BTreeSet,
    io::{self, Write as _},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use pos_core::{
    ErasureHostErrorV1, ErasureReferenceV1, LocalErasureBundleV1, OwnerIdV1, PersonSealPortV1,
    ResidentKeyStoreErrorV1, WallTime,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_local_erasure_loader::composition::{
    compose_local_erasure, LocalErasureLoadInputsV1, LocalErasureTrustCredentialsV1,
};
use pos_local_erasure_loader::credentials::{open_exact_credentials, ExactCredentialsV1};
use pos_local_erasure_loader::deployment_trust::RELEASE_TRUST_CREDENTIAL_NAME;
use pos_local_erasure_loader::{
    LocalErasureLoadErrorV1, LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME,
    LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
};
use pos_runtime::{
    local_erasure_execution_binding_v1, ErasureCoordinatorCompositionV1, ErasureExecutionHostV1,
    LocalErasureAdvanceV1, LocalErasureDriverV1, LocalErasureSignerV1, LocalErasureStepV1,
    LocalErasureSweepV1,
};
use pos_store::sqlite::SqliteStore;
use thiserror::Error;
use tokio::{sync::Notify, task::JoinHandle, time::MissedTickBehavior};

use crate::executor::{StoreExecutor, WeakStoreExecutor};
use crate::local_erasure_provision::{signer_material, LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME};
use crate::resident_service::{
    keep_inference_keys, keep_resident_keys, InferenceKeysV1, InferencePlacesV1, ResidentKeysV1,
    ResidentPathsV1, ResidentPlaceRunnerV1, ResidentServeErrorV1, ResidentSourceV1,
};
use crate::telemetry::{TaskStateV1, TaskV1, TelemetryV1};
use crate::Gateway;

/// Write one payload-free line to standard error; the stream's lock is
/// released at the end of the write. A macro, like `main`'s
/// `output_stderr!`, because its only effect is the write.
macro_rules! announce {
    ($($line:tt)*) => {
        drop(writeln!(io::stderr().lock(), $($line)*))
    };
}

/// The four credentials `serve --require-local-erasure` reads, sorted.
pub const LOCAL_ERASURE_SERVE_CREDENTIAL_NAMES: [&str; 4] = [
    LOCAL_ERASURE_BUNDLE_CREDENTIAL_NAME,
    LOCAL_ERASURE_BUNDLE_SIGNATURE_CREDENTIAL_NAME,
    LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME,
    RELEASE_TRUST_CREDENTIAL_NAME,
];

/// The length of the signer credential, a 32-byte Ed25519 seed.
const LOCAL_ERASURE_SIGNER_SEED_BYTES: usize = 32;

/// How often the driver wakes without an admission, to resume deferred
/// steps and the automatic retries of transient negatives.
pub const LOCAL_ERASURE_DRIVER_TICK: Duration = Duration::from_secs(10);

/// Closed, payload-free reasons `serve --require-local-erasure` refuses to
/// start.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum LocalErasureServeErrorV1 {
    /// The shared loader refuses the credential directory, a bundle or
    /// release-anchor credential, the deployment trust, the store's Local
    /// Principal or the installed bundle.
    #[error(transparent)]
    Load(LocalErasureLoadErrorV1),
    /// The signer credential is not a readable, protected 32-byte Ed25519
    /// seed; a longer credential is refused without reading it.
    #[error("the local erasure signer credential is not a 32-byte Ed25519 seed")]
    SignerCredentialInvalid,
    /// The signer credential is not the signer key the bundle pins.
    #[error("the local erasure signer credential is not the signer key the bundle pins")]
    SignerMismatch,
    /// The store does not exist (composition never creates it), cannot be
    /// opened or is not bound to a compiled execution mode.
    #[error("the local erasure store cannot be read")]
    StoreUnavailable,
}

/// The inputs of `serve --require-local-erasure`.
#[derive(Clone, Copy, Debug)]
pub struct LocalErasureServeInputsV1<'a> {
    /// The Gateway's `SQLite` store.
    pub sqlite_path: &'a str,
    /// The serve unit's validated credential directory.
    pub credential_directory: &'a Path,
    /// The deployment trust state store,
    /// [`pos_local_erasure_loader::deployment_trust::DEPLOYMENT_TRUST_STATE_PATH`]
    /// in production.
    pub trust_state: &'a Path,
    /// Whether the directory also holds the three Fork-admission
    /// credentials of `--require-local-fork-authority`.
    pub with_fork_authority: bool,
}

/// Open the serve unit's credential directory, which holds exactly the
/// four erasure credentials and, when the deployment also requires the
/// Local Fork authority, the three Fork-admission credentials; read the
/// shared bundle and release-anchor credentials and the signer seed.
fn serve_credentials(
    inputs: &LocalErasureServeInputsV1<'_>,
) -> Result<(LocalErasureTrustCredentialsV1, SigningKeyMaterial), LocalErasureServeErrorV1> {
    open_exact_credentials(
        inputs.credential_directory,
        &serve_credential_names(inputs.credential_directory, inputs.with_fork_authority),
        rustix::process::geteuid().as_raw(),
    )
    .ok()
    .ok_or(LocalErasureServeErrorV1::Load(
        LocalErasureLoadErrorV1::Credentials,
    ))
    .and_then(|credentials| {
        LocalErasureTrustCredentialsV1::read(&credentials)
            .map_err(LocalErasureServeErrorV1::Load)
            .and_then(|trust| signer_seed(&credentials).map(|signer| (trust, signer)))
    })
}

/// The sorted credential names of the serve unit's directory, which may also
/// hold the resident keys' credential.
fn serve_credential_names(directory: &Path, with_fork_authority: bool) -> Vec<&'static str> {
    let alongside: &[&str] = if with_fork_authority {
        &crate::local_fork_authentication::MANAGED_CREDENTIAL_NAMES
    } else {
        &[]
    };
    LOCAL_ERASURE_SERVE_CREDENTIAL_NAMES
        .iter()
        .chain(alongside)
        .copied()
        .chain(crate::resident_keys::served_credential_name(directory))
        .chain(crate::export_signer::served_export_signer_name(directory))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Where this serve's resident keys are, with the last moment of its erasure
/// bundle.
fn resident_source(inputs: &LocalErasureServeInputsV1<'_>, bundle: &[u8]) -> ResidentSourceV1 {
    ResidentSourceV1 {
        paths: ResidentPathsV1::default(),
        database: PathBuf::from(inputs.sqlite_path),
        credential_directory: inputs.credential_directory.to_path_buf(),
        second_place: None,
        bundle_expiry: LocalErasureBundleV1::from_canonical_cbor(bundle)
            .map_or(0, |bundle| bundle.expiry),
        place: ResidentPlaceRunnerV1::default(),
    }
}

/// The role-2 signer's 32-byte Ed25519 seed credential; a longer
/// credential is refused without reading it.
fn signer_seed(
    credentials: &ExactCredentialsV1,
) -> Result<SigningKeyMaterial, LocalErasureServeErrorV1> {
    credentials
        .read(
            LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME,
            LOCAL_ERASURE_SIGNER_SEED_BYTES,
        )
        .ok()
        .and_then(|seed| signer_material(&seed).ok())
        .ok_or(LocalErasureServeErrorV1::SignerCredentialInvalid)
}

/// The role-2 signer of `signer` under the identity the verified `bundle`
/// pins, or [`LocalErasureServeErrorV1::SignerMismatch`] when the bundle
/// pins another key.
fn bundle_signer(
    bundle: &[u8],
    signer: SigningKeyMaterial,
) -> Result<LocalErasureSignerV1, LocalErasureServeErrorV1> {
    LocalErasureBundleV1::from_canonical_cbor(bundle)
        .ok()
        .filter(|pinned| pinned.signer_public_key == *signer.public_verification_key().as_bytes())
        .and_then(|pinned| {
            std::str::from_utf8(&pinned.signer_identity.owner_id)
                .ok()
                .and_then(|owner| OwnerIdV1::new(owner).ok())
                .map(|owner| (owner, pinned.signer_identity.epoch))
        })
        .map(|(owner, epoch)| LocalErasureSignerV1::new(signer, owner, epoch))
        .ok_or(LocalErasureServeErrorV1::SignerMismatch)
}

/// Open the existing store at `sqlite_path` as provisioning does: attached
/// to its binding, which must be a compiled execution mode (ADR-134 §8).
/// A path that names no file is refused before the store opens, so
/// composition never creates a database.
fn open_bound_store(sqlite_path: &str) -> Result<SqliteStore, LocalErasureServeErrorV1> {
    Some(sqlite_path)
        .filter(|path| Path::new(path).is_file())
        .ok_or(LocalErasureServeErrorV1::StoreUnavailable)
        .and_then(|path| SqliteStore::open(path).map_err(bound_store_error))
        .and_then(|mut store| {
            crate::mode_profile::attach_offline_writer_v1(&mut store)
                .ok()
                .map(|_| store)
                .ok_or(LocalErasureServeErrorV1::StoreUnavailable)
        })
}

/// A failed store open: a version refusal keeps its message.
fn bound_store_error(error: pos_core::error::CoreError) -> LocalErasureServeErrorV1 {
    error
        .into_store_version()
        .map_or(LocalErasureServeErrorV1::StoreUnavailable, |refusal| {
            LocalErasureServeErrorV1::Load(LocalErasureLoadErrorV1::StoreVersion(refusal))
        })
}

/// The erasure authority one serve composes: the closed authority, or the
/// Local erasure authority with the driver of its signer.
pub struct LocalErasureServeV1 {
    composition: ErasureCoordinatorCompositionV1,
    driver: Option<LocalErasureDriverV1>,
    pub(crate) resident: Option<ResidentSourceV1>,
    keys: Option<Arc<ResidentKeysV1>>,
}

impl LocalErasureServeV1 {
    /// The closed erasure authority of a serve without
    /// `--require-local-erasure`.
    #[must_use]
    pub fn closed() -> Self {
        Self {
            composition: ErasureCoordinatorCompositionV1::closed(),
            driver: None,
            resident: None,
            keys: None,
        }
    }

    /// The Local erasure authority of `inputs`, or the closed authority
    /// without them.
    ///
    /// # Errors
    /// Returns the [`LocalErasureServeErrorV1`] that refuses startup.
    pub fn for_serve(
        inputs: Option<LocalErasureServeInputsV1<'_>>,
    ) -> Result<Self, LocalErasureServeErrorV1> {
        inputs.map_or_else(|| Ok(Self::closed()), Self::local)
    }

    /// Compose the Local erasure authority over the store of `inputs` with
    /// this binary's executor binding, then the driver of its signer.
    fn local(inputs: LocalErasureServeInputsV1<'_>) -> Result<Self, LocalErasureServeErrorV1> {
        serve_credentials(&inputs).and_then(|(trust, signer)| {
            open_bound_store(inputs.sqlite_path)
                .and_then(|mut store| {
                    let binding = local_erasure_execution_binding_v1();
                    compose_local_erasure(
                        &mut store,
                        &LocalErasureLoadInputsV1 {
                            bundle: &trust.bundle,
                            bundle_signature: &trust.bundle_signature,
                            trust_state: inputs.trust_state,
                            execution_binding: Some(&binding),
                        },
                        trust.release,
                    )
                    .map_err(LocalErasureServeErrorV1::Load)
                })
                .and_then(|composition| {
                    bundle_signer(&trust.bundle, signer).map(|signer| Self {
                        composition,
                        driver: Some(LocalErasureDriverV1::new(signer)),
                        resident: Some(resident_source(&inputs, &trust.bundle)),
                        keys: None,
                    })
                })
        })
    }

    /// Name the directory that the resident keys' copy goes to.
    #[must_use]
    pub fn naming_second_place(mut self, second_place: Option<&Path>) -> Self {
        if let Some(source) = self.resident.as_mut() {
            source.second_place = second_place.map(Path::to_path_buf);
        }
        self
    }

    /// [`Self`] with its resident keys at `paths` instead of the host's own places.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub(crate) fn with_resident_paths(mut self, paths: ResidentPathsV1) -> Self {
        if let Some(source) = self.resident.as_mut() {
            source.paths = paths;
        }
        self
    }

    /// Whether the composition names where its resident keys are.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) const fn holds_resident_source(&self) -> bool {
        self.resident.is_some()
    }

    /// The composition the erasure host opens with.
    #[must_use]
    pub const fn composition(&self) -> &ErasureCoordinatorCompositionV1 {
        &self.composition
    }

    /// Run the start check of the host's resident keys, once the host is
    /// recovered and bound and before anything sweeps its store: a refused
    /// start changes nothing more.
    ///
    /// The host is then given its key file step, and its store the service
    /// that holds person keys. A closed composition and a host without
    /// resident keys hold none, and the store is told so. A caller does this
    /// before it rebuilds the claims of running Forks.
    ///
    /// # Errors
    /// Returns the [`ResidentServeErrorV1`] that refuses startup.
    pub fn hold_resident_keys(
        mut self,
        host: &mut ErasureExecutionHostV1,
    ) -> Result<Self, ResidentServeErrorV1> {
        let held = self.resident.take().map(|source| source.hold(host));
        self.keys = held.transpose()?.flatten();
        let service = self
            .keys
            .clone()
            .map(|keys| keys as Arc<dyn PersonSealPortV1>);
        host.serve_person_keys(service)
            .or(Err(ResidentServeErrorV1::Store))
            .map(|()| self)
    }

    /// After the host is recovered, bound and holds its resident keys, run the
    /// Local startup sweep once and announce its count on standard error; a
    /// closed composition runs none.
    #[must_use]
    pub fn start(self, host: &mut ErasureExecutionHostV1) -> LocalErasureStartV1 {
        LocalErasureStartV1 {
            started: self.driver.map(|driver| {
                let sweep = LocalErasureDriverV1::sweep(host);
                announce!("piglor-gateway local erasure startup sweep: {sweep:?}");
                (driver, sweep)
            }),
            keys: self.keys,
            inference: InferencePlacesV1::default(),
        }
    }
}

/// A started erasure authority: the driver and the startup sweep outcome
/// of a Local composition, nothing for a closed one.
#[derive(Default)]
pub struct LocalErasureStartV1 {
    started: Option<(LocalErasureDriverV1, LocalErasureSweepV1)>,
    keys: Option<Arc<ResidentKeysV1>>,
    pub(crate) inference: InferencePlacesV1,
}

impl LocalErasureStartV1 {
    /// The startup sweep outcome, `None` for a closed composition.
    #[must_use]
    pub fn sweep(&self) -> Option<LocalErasureSweepV1> {
        self.started.as_ref().map(|(_, sweep)| *sweep)
    }
}

/// The hook a served erasure admission calls so the driver runs at once
/// instead of at its next tick.
#[derive(Clone, Debug)]
pub struct LocalErasureTriggerV1(
    Arc<Notify>,
    Option<Arc<ResidentKeysV1>>,
    Arc<InferenceKeysV1>,
);

impl LocalErasureTriggerV1 {
    /// A trigger without a driver that only hands a test's `keys` to the
    /// routes.
    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn of_keys_for_test(keys: Arc<ResidentKeysV1>) -> Self {
        let inference = InferenceKeysV1::new(InferencePlacesV1::default());
        Self(Arc::default(), Some(keys), Arc::new(inference))
    }

    /// Report a new erasure admission.
    pub fn admitted(&self) {
        self.0.notify_one();
    }

    /// The resident keys of the Gateway this trigger is bound to.
    pub(crate) const fn resident_keys(&self) -> Option<&Arc<ResidentKeysV1>> {
        self.1.as_ref()
    }

    /// The provenance keys of that Gateway, which the inference service holds.
    pub(crate) const fn inference_keys(&self) -> &Arc<InferenceKeysV1> {
        &self.2
    }
}

/// The background driver of a Local composition; inert for a closed one.
pub struct LocalErasureDriverTaskV1 {
    running: Option<(LocalErasureTriggerV1, JoinHandle<()>)>,
    telemetry: TelemetryV1,
}

impl LocalErasureDriverTaskV1 {
    /// Spawn the driver of `started` over `gateway`'s store executor. It
    /// runs once at once, then on every tick and every admission, and
    /// ends once the executor is no longer open.
    #[must_use]
    pub fn spawn(gateway: &Gateway, started: LocalErasureStartV1) -> Self {
        Self::spawn_every(gateway, started, LOCAL_ERASURE_DRIVER_TICK)
    }

    /// [`Self::spawn`] with the tick `every`.
    pub(crate) fn spawn_every(
        gateway: &Gateway,
        started: LocalErasureStartV1,
        every: Duration,
    ) -> Self {
        Self {
            running: started.started.map(|(driver, _)| {
                let wake = Arc::new(Notify::new());
                let driving = drive(
                    gateway.store.downgrade(),
                    Arc::new(driver),
                    (Arc::clone(&wake), started.keys.clone()),
                    every,
                    gateway.telemetry.clone(),
                );
                let keeping = keep_resident_keys(
                    started.keys.clone(),
                    gateway.store.downgrade(),
                    every,
                    gateway.counterfactual.wake_signal(),
                );
                let inference = Arc::new(InferenceKeysV1::new(started.inference));
                let connected =
                    keep_inference_keys(Arc::clone(&inference), gateway.store.downgrade(), every);
                let task = tokio::spawn(async move {
                    tokio::join!(driving, keeping, connected);
                });
                let trigger = LocalErasureTriggerV1(wake, started.keys, inference);
                gateway.bind_local_erasure_trigger(trigger.clone());
                (trigger, task)
            }),
            telemetry: gateway.telemetry.clone(),
        }
    }

    /// The admission hook, `None` for a closed composition.
    #[must_use]
    pub fn trigger(&self) -> Option<LocalErasureTriggerV1> {
        self.running.as_ref().map(|(trigger, _)| trigger.clone())
    }

    /// Stop the driver before the executor drains, and log whether it had
    /// panicked.
    pub async fn stop(self) {
        if let Some((_, task)) = self.running {
            task.abort();
            let ended = task.await;
            self.telemetry.task_ended(TaskV1::ErasureDriver, &ended);
        }
    }
}

/// The driver loop: wake on a tick or an admission, then submit one step
/// per store command until no request has one due; end once the executor
/// is gone or no longer open.
async fn drive(
    executor: WeakStoreExecutor,
    driver: Arc<LocalErasureDriverV1>,
    (wake, keys): (Arc<Notify>, Option<Arc<ResidentKeysV1>>),
    every: Duration,
    telemetry: TelemetryV1,
) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        // Each arm binds its future's output: the tick's instant, the
        // notification's unit.
        let admitted = tokio::select! {
            _instant = tick.tick() => false,
            () = wake.notified() => true,
        };
        let Some(store) = executor.upgrade().filter(StoreExecutor::is_ready) else {
            break;
        };
        let (deferred, unfinished) = wake_once(&store, &driver).await;
        // A request that this wake froze has its log entry written when the
        // key file is looked after. One that is frozen later waits for the
        // next look.
        nudge_keys(keys.as_ref().filter(|_| admitted));
        log_wake(&telemetry, deferred);
        show_unfinished(&telemetry, unfinished);
    }
}

/// Have the key file of `keys`, if there are any to tell, looked after.
fn nudge_keys(keys: Option<&Arc<ResidentKeysV1>>) {
    if let Some(keys) = keys {
        keys.nudge();
    }
}

/// What a wake left unfinished: how many requests, and the earliest freeze
/// of one.
type UnfinishedV1 = (usize, Option<WallTime>);

/// Show what a wake left `unfinished`.
///
/// A wake that could not list the requests, or read a freeze time, keeps what
/// was shown before.
fn show_unfinished(telemetry: &TelemetryV1, unfinished: Option<UnfinishedV1>) {
    if let Some((count, frozen)) = unfinished {
        telemetry.erasures(count, frozen);
    }
}

/// One step of `driver` and, when it found none due, what that leaves
/// unfinished, so the count and the freeze times are read together.
fn step_and_measure(
    host: &mut ErasureExecutionHostV1,
    driver: &LocalErasureDriverV1,
) -> Result<(LocalErasureAdvanceV1, Option<UnfinishedV1>), ErasureHostErrorV1> {
    driver.advance(host).map(|advanced| {
        let unfinished = (advanced.step == LocalErasureStepV1::Idle)
            .then(|| measured(host, &advanced.deferred))
            .flatten();
        (advanced, unfinished)
    })
}

/// The unfinished `requests`, `None` when a freeze time cannot be read.
fn measured(
    host: &mut ErasureExecutionHostV1,
    requests: &[ErasureReferenceV1],
) -> Option<UnfinishedV1> {
    earliest_freeze(host, requests)
        .ok()
        .and_then(Result::ok)
        .map(|frozen| (requests.len(), frozen))
}

/// The earliest freeze time noted for one of `requests`; a time that could
/// not be read is an error, not an absent one.
fn earliest_freeze(
    host: &mut ErasureExecutionHostV1,
    requests: &[ErasureReferenceV1],
) -> Result<Result<Option<WallTime>, ResidentKeyStoreErrorV1>, ErasureHostErrorV1> {
    host.command_sender().and_then(|mut sender| {
        sender.with_resident_key_store(|store| {
            requests
                .iter()
                .try_fold(None, |earliest: Option<WallTime>, request| {
                    store
                        .resident_freeze_time(*request)
                        .map(|frozen| earliest.into_iter().chain(frozen).min())
                })
        })
    })
}

/// Log the driver's state after a wake that left `deferred` requests; a
/// change of the state alone is logged.
fn log_wake(telemetry: &TelemetryV1, deferred: usize) {
    let state = if deferred == 0 {
        TaskStateV1::Ok
    } else {
        TaskStateV1::Deferred
    };
    telemetry.task(TaskV1::ErasureDriver, state, deferred as u64);
}

/// One wake of the driver: one step per store command until no request has
/// one due or a command fails. It returns how many distinct requests had a
/// step fail and deferred to a later wake, and what is left unfinished.
///
/// That is the requests deferred by the command that found no step due,
/// which tried every request: a finished one has nothing due. A wake that
/// ended on a failed command does not know them.
async fn wake_once(
    store: &StoreExecutor,
    driver: &Arc<LocalErasureDriverV1>,
) -> (usize, Option<UnfinishedV1>) {
    let mut deferred = BTreeSet::new();
    let mut unfinished = None;
    while let Ok(Some(Ok((advanced, measured)))) = store
        .run_on_host({
            let driver = Arc::clone(driver);
            move |host| step_and_measure(host, &driver)
        })
        .await
    {
        deferred.extend(advanced.deferred.iter().copied());
        if advanced.step == LocalErasureStepV1::Idle {
            unfinished = measured;
            break;
        }
    }
    (deferred.len(), unfinished)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod tests;
