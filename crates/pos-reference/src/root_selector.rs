//! Final composition and activation for ADR-069's root-owned selector.
//!
//! This module owns no caller-configurable authority. It opens exactly one
//! SIC1 state and binds the fixed administrative listener before anything
//! else. Without a pending SIR1 it admits the provider runtime, binds the
//! evaluator listener, and keeps both pathname identities under one admission
//! lifetime. With a pending SIR1 it binds no evaluator listener and runs one
//! root-owned recovery operation (ADR-069 R12 §6, §8). Only its durable
//! completion leads to a normal open from the next SIC1; a failure leaves the
//! selector closed, serving only that transaction's mode-1 challenge. A live
//! update that fails after its SIR1 commit in a running selector is overdue:
//! admission stays closed, the selector removes its own evaluator leaf and
//! enters the same pending-recovery path.

mod evaluator_watch;
mod provider_control;
mod recovery_pending;
mod runtime_start;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(test)]
use std::sync::atomic::AtomicUsize;

use rustix::fs::{chmodat, fsync, mkdirat, statat, unlinkat, AtFlags, FileType, Mode};
use rustix::net::sockopt::socket_peercred;

use crate::control_framing::{self, ControlFrameError};
use crate::provider_transport::{
    AuthenticatedProviderExecution, AuthenticatedProviderTerminal, PostAdmissionProviderFailure,
    ProviderControlError, ProviderRequestAdmission, ProviderTransport, ProviderTransportError,
    ReadSeek,
};
#[cfg(test)]
use crate::sandbox_provider_protocol::SandboxExecuteRequest;
use crate::sandbox_provider_protocol::{
    AdmittedSandboxImage, AuthenticatedCancellation, AuthenticatedReconciliation, LaunchPolicy,
    ReconciliationEvidenceFields, SandboxCancelRequest, SandboxLocalError, SandboxLocalErrorCode,
    SandboxLocalErrorPhase, SandboxProviderError, SandboxProviderErrorCode,
    SandboxProviderOperation, SandboxReconcileRequest, SignedImageManifest,
    VerifiedSandboxImageProof,
};
#[cfg(test)]
use crate::selector::installation::authority::ProviderRuntimeSlot;
use crate::selector::installation::authority::{
    fresh_selector_id, AdmittedProviderRuntime, AdmittedSelectorProvider,
    AuthenticatedSelectorBootstrap, CommittedInstallationUpdate, InstallationChallenge,
    InstallationRecoverySnapshot, InstallationUpdateCommitError,
};
use crate::selector::installation::{
    open_directory_chain, FixedInstallation, InstallationObjectKind, InstalledSelectorState,
};
use crate::selector::recovery::{
    require_absent_evaluator_endpoint, PendingRecoveryTarget, ProviderTerminationAuthority,
    RecoveryHost,
};
use crate::selector::runtime_lifecycle::ProviderLifecyclePort;
use crate::selector::SelectorBoundaryError;

#[cfg(test)]
use crate::selector_protocol::decode_request;
use crate::selector_protocol::{
    decode_staged_request, encode_authenticated_reply, encode_local_error_reply,
    AuthenticatedSelectorReply, DecodedSelectorRequest, EncodedSelectorReply,
    SelectorProviderTerminal,
};
use evaluator_watch::{execute_watched, InFlightAttempt};
use provider_control::AttemptControl;
use recovery_pending::DiagnosticSink;

const CONTROL_LIMIT: u32 = 16 * 1024 * 1024;
const CONTROL_LIMIT_BYTES: usize = 16 * 1024 * 1024;
const SELECTOR_INPUT_LIMIT: u64 = 128 * 1024 * 1024;
const CONTROL_ARTIFACT_LIMIT: u64 = 16 * 1024 * 1024;
const MAX_RETAINED_EVALUATION_NAMESPACES: usize = 256;
const ROOT_UID: u32 = 0;
const INITIAL_IO_TIMEOUT: Duration = Duration::from_secs(30);
const LIVE_UPDATE_TIMEOUT: Duration = Duration::from_millis(100);
const SELECTOR_SOCKET_MODE: u32 = 0o600;
#[cfg(test)]
const SELECTOR_PARENT_MODE: u32 = 0o700;
const GROUP_OR_OTHER_WRITE: u32 = 0o022;
const SANDBOX_SELECTOR_SOCKET_RELATIVE: &str = "run/pigloros/sandbox-provider.sock";
const SANDBOX_ADMIN_SOCKET_RELATIVE: &str = "run/pigloros/sandbox-selector-admin.sock";
const SANDBOX_RECOVERY_DIRECTORY_RELATIVE: &str = "run/pigloros/sandbox-selector-recovery";

fn artifact_invalid<T>(_: T) -> SelectorBoundaryError {
    SelectorBoundaryError::ArtifactInvalid
}

fn selector_unavailable<T>(_: T) -> SelectorBoundaryError {
    SelectorBoundaryError::SelectorUnavailable
}

fn io_error<T>(_: T) -> SelectorBoundaryError {
    SelectorBoundaryError::Io
}

fn map_to_unit_error<T>(_: T) {}

/// Authenticated selector composition before fixed runtime activation.
///
/// It is opened only from an admissible installation: with a pending SIR1 the
/// selector never authenticates the current SIC1 for admission.
/// [`RootSelectorRuntime`] owns the only production activation path.
struct RootSelectorComposition {
    service: RootSelectorService<SelectedProviderTransport>,
    updates: Mutex<()>,
    /// Bound for one committed live update's provider control exchange.
    live_update_timeout: Duration,
    /// The one lifecycle port. It started the current runtime and replaces it
    /// after every timely live update (ADR-069 R11 §8.6).
    lifecycle: SelectorPort,
    executable_digest: runtime_start::ExecutableDigest,
}

/// The one lifecycle port, shared by normal open and the termination
/// authority.
type SelectorPort = Arc<dyn ProviderLifecyclePort + Send + Sync>;

/// Builds the kernel view of a recovery operation from the retained
/// recovery directory and the executable digest. Production uses
/// [`RecoveryHost::fixed`].
type RecoveryHostFactory = fn(Arc<File>, runtime_start::ExecutableDigest) -> RecoveryHost;

/// What a normal open needs besides the authenticated state: the retained
/// recovery directory, the one lifecycle port and the executable digest,
/// and how the termination authority views the kernel.
#[derive(Clone)]
struct NormalOpen {
    recovery_directory: Arc<File>,
    port: SelectorPort,
    executable_digest: runtime_start::ExecutableDigest,
    recovery_host: RecoveryHostFactory,
}

impl NormalOpen {
    /// Normal open from `bootstrap` (R12 §8): start and admit the runtime,
    /// then bind the evaluator listener once the administrative one is
    /// verified.
    fn open(
        &self,
        administrator: &OwnedAdministratorListener,
        bootstrap: AuthenticatedSelectorBootstrap,
    ) -> Result<SelectorMode, SelectorBoundaryError> {
        RootSelectorComposition::open(bootstrap, self.clone()).and_then(|composition| {
            administrator
                .verify()
                .and_then(|()| OwnedSelectorListener::bind())
                .map(|evaluator| SelectorMode::Admitting {
                    composition,
                    evaluator,
                    opening: self.clone(),
                })
        })
    }

    /// What the fixed installation, as it now stands, lets the selector
    /// serve (R12 §8). Activation and the overdue transition both enter
    /// here, so a live update that failed after its SIR1 commit is handled
    /// exactly as a restart would handle it.
    ///
    /// Without a pending SIR1 this is a normal open. With one, the evaluator
    /// pathname must be absent and SIR1 must authenticate; then one recovery
    /// operation runs. Its durable completion opens normally from the next
    /// SIC1, and its failure leaves the selector in `RecoveryPending`.
    ///
    /// # Errors
    /// Returns a closed boundary error when the installation cannot be
    /// opened, an evaluator node exists or SIR1 fails authentication while
    /// recovery is pending, or the normal open fails.
    fn open_installation(
        self,
        administrator: &OwnedAdministratorListener,
    ) -> Result<SelectorMode, SelectorBoundaryError> {
        InstalledSelectorState::open_fixed()
            .map_err(SelectorBoundaryError::from)
            .and_then(|installed| match installed {
                FixedInstallation::Admissible(installed) => installed
                    .authenticate_bootstrap()
                    .map_err(SelectorBoundaryError::from)
                    .and_then(|bootstrap| self.open(administrator, bootstrap)),
                FixedInstallation::RecoveryPending(installed) => require_absent_evaluator_endpoint(
                    Path::new(crate::selector::SANDBOX_SELECTOR_SOCKET),
                )
                .and_then(|()| PendingRecoveryTarget::load(&installed))
                .map_err(SelectorBoundaryError::from)
                .and_then(|target| {
                    let recovery = recovery_pending::PendingRecovery::fixed(target, self);
                    let operation = recovery.begin_recovery_operation();
                    match operation {
                        Ok(completed) => recovery.open(administrator, completed.bootstrap),
                        Err(_) => Ok(SelectorMode::RecoveryPending(recovery)),
                    }
                }),
            })
    }

    /// The root-owned termination authority over the same port, checking
    /// against the fixed recovery directory and kernel views.
    fn authority(&self) -> ProviderTerminationAuthority<dyn ProviderLifecyclePort + Send + Sync> {
        ProviderTerminationAuthority::new(
            Arc::clone(&self.port),
            (self.recovery_host)(Arc::clone(&self.recovery_directory), self.executable_digest),
        )
    }
}

struct ReceivedInstallationUpdate {
    challenge: InstallationChallenge,
    bytes: Vec<u8>,
}

struct ClosedInstallationUpdate {
    admission: ClosedSelectorAdmission,
    received: ReceivedInstallationUpdate,
}

struct CommittedClosedInstallationUpdate {
    admission: ClosedSelectorAdmission,
    committed: CommittedInstallationUpdate,
}

struct SynchronizedInstallationUpdate {
    admission: ClosedSelectorAdmission,
    successor: AuthenticatedSelectorBootstrap,
    acknowledgement: Vec<u8>,
    /// The cancelled-attempt set the authenticated RCA1 echoes (R11 §8.6 m10).
    cancelled_attempt_ids: Vec<[u8; 16]>,
}

/// How a failed administrative transaction leaves an admitting selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
enum InstallationUpdateError {
    /// Nothing this transaction changed needs recovery: it failed before
    /// the SIR1 commit was attempted (previous-state admission is reopened),
    /// or only its acknowledgement could not be delivered after the
    /// successor was admitted. Serving continues.
    #[error(transparent)]
    Refused(SelectorBoundaryError),
    /// The live update did not end with the successor admitted, from the
    /// SIR1 commit attempt on: a failed SIR1 rename or durability step, a
    /// timeout, EOF or bad RCA1, or a failed retirement after completion.
    /// Admission stays closed and the selector re-enters from the
    /// installation as it stands (ADR-069 R12 §8): `RecoveryPending` while
    /// SIR1 exists, otherwise a normal open (crash rows 1 and 8). A failed
    /// SIR1 rename leaves no SIR1, so it heals through that normal open.
    #[error(transparent)]
    Overdue(SelectorBoundaryError),
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
enum PrepareLiveUpdateError {
    #[error(transparent)]
    BeforeRecovery(SelectorBoundaryError),
    #[error(transparent)]
    RecoveryPending(SelectorBoundaryError),
}

impl From<InstallationUpdateCommitError> for PrepareLiveUpdateError {
    fn from(error: InstallationUpdateCommitError) -> Self {
        match error {
            InstallationUpdateCommitError::BeforeRecovery(error) => Self::BeforeRecovery(error),
            InstallationUpdateCommitError::RecoveryPending(error) => Self::RecoveryPending(error),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SocketIdentity {
    device: u64,
    inode: u64,
}

struct OwnedSocketPath {
    parent: File,
    parent_path: PathBuf,
    leaf: OsString,
    identity: SocketIdentity,
    owner_uid: u32,
}

impl OwnedSocketPath {
    fn capture(
        parent: File,
        parent_path: PathBuf,
        leaf: OsString,
        owner_uid: u32,
    ) -> Result<Self, SelectorBoundaryError> {
        let (identity, _) = named_socket(&parent, &leaf, owner_uid)?;
        Ok(Self {
            parent,
            parent_path,
            leaf,
            identity,
            owner_uid,
        })
    }

    fn finish_setup(&self, parent_path: &Path) -> Result<(), SelectorBoundaryError> {
        if parent_path != self.parent_path {
            return Err(SelectorBoundaryError::ArtifactInvalid);
        }
        chmodat(
            &self.parent,
            Path::new(&self.leaf),
            Mode::from_raw_mode(SELECTOR_SOCKET_MODE),
            AtFlags::empty(),
        )
        .map_err(io_error)?;
        self.verify()
    }

    fn verify(&self) -> Result<(), SelectorBoundaryError> {
        validate_listener_parent(&self.parent_path, &self.parent, self.owner_uid)?;
        let current = listener_socket_identity(&self.parent, &self.leaf, self.owner_uid)?;
        require_same_socket(current, self.identity)
    }

    fn remove(&self) -> Result<(), SelectorBoundaryError> {
        self.verify()?;
        remove_matching_socket(&self.parent, &self.leaf, self.identity, self.owner_uid)
    }
}

/// Identity-bound owner of the fixed evaluator listener.
///
/// Constructing this type is the activation step owned by #359. Merely opening
/// [`RootSelectorComposition`] never binds the fixed endpoint. Cleanup retains
/// the root-owned parent directory and removes the pathname only while it still
/// names the socket inode created by this owner.
struct OwnedSelectorListener {
    listener: UnixListener,
    path: OwnedSocketPath,
    owned: bool,
}

/// Identity-bound owner of the fixed root-administrator listener.
struct OwnedAdministratorListener {
    inner: OwnedSelectorListener,
}

/// Activated root selector: the fixed administrative listener and what the
/// installation state lets it serve.
pub struct RootSelectorRuntime {
    administrator: OwnedAdministratorListener,
    mode: SelectorMode,
}

/// What an activated selector serves (ADR-069 R12 §8).
enum SelectorMode {
    /// Normal open: the provider runtime is admitted and the evaluator
    /// listener is bound beside the administrative one. `opening` is kept
    /// for the overdue transition.
    Admitting {
        composition: RootSelectorComposition,
        evaluator: OwnedSelectorListener,
        opening: NormalOpen,
    },
    /// A SIR1 is pending. No evaluator pathname exists, and the administrative
    /// listener answers only the pending transaction.
    RecoveryPending(recovery_pending::PendingRecovery),
}

impl SelectorMode {
    /// Serve this mode beside `administrator`: both listeners while
    /// admitting, and only the pending transaction while a SIR1 is pending.
    ///
    /// A live update that fails after its SIR1 commit is overdue (R12 §8,
    /// O6): admission stays closed, the selector removes its own evaluator
    /// leaf under the revalidated identity, and runs one recovery operation
    /// now, from the installation as it then stands.
    fn serve(self, administrator: OwnedAdministratorListener) -> Result<(), SelectorBoundaryError> {
        match self {
            Self::Admitting {
                composition,
                evaluator,
                opening,
            } => serve_admitting(&administrator, composition, &evaluator)
                .and_then(|()| evaluator.close())
                .and_then(|()| opening.open_installation(&administrator))
                .and_then(|mode| mode.set_nonblocking().map(|()| mode))
                .and_then(|mode| mode.serve(administrator)),
            Self::RecoveryPending(recovery) => recovery
                .serve(&administrator)
                .and_then(|bootstrap| recovery.open(&administrator, bootstrap))
                .and_then(|mode| mode.set_nonblocking().map(|()| mode))
                .and_then(|mode| mode.serve(administrator)),
        }
    }

    fn set_nonblocking(&self) -> Result<(), SelectorBoundaryError> {
        match self {
            Self::Admitting { evaluator, .. } => evaluator.set_nonblocking(),
            Self::RecoveryPending(_) => Ok(()),
        }
    }
}

#[derive(Default)]
struct EvaluatorWorkers {
    handles: Vec<thread::JoinHandle<()>>,
}

struct EvaluatorServeResult {
    listener: Result<(), SelectorBoundaryError>,
    workers: EvaluatorWorkers,
}

impl EvaluatorWorkers {
    fn spawn(&mut self, composition: Arc<RootSelectorComposition>, stream: UnixStream) {
        self.handles.push(thread::spawn(move || {
            let _evaluation_result = composition.evaluate_root_connection(stream);
        }));
    }

    fn reap_finished(&mut self) -> Result<(), SelectorBoundaryError> {
        while let Some(index) = self
            .handles
            .iter()
            .position(thread::JoinHandle::is_finished)
        {
            self.handles
                .swap_remove(index)
                .join()
                .map_err(selector_unavailable)?;
        }
        Ok(())
    }

    fn join_all(mut self) -> Result<(), SelectorBoundaryError> {
        self.handles
            .drain(..)
            .try_for_each(|worker| worker.join().map_err(selector_unavailable))
    }
}

impl OwnedSelectorListener {
    /// Bind and own the fixed evaluator listener.
    ///
    /// # Errors
    ///
    /// Returns a closed boundary error if the root-owned runtime directory is
    /// unsafe, the endpoint already exists, or the bound socket cannot be
    /// authenticated through the retained parent directory.
    fn bind() -> Result<Self, SelectorBoundaryError> {
        Self::bind_fixed(Path::new(SANDBOX_SELECTOR_SOCKET_RELATIVE))
    }

    fn bind_fixed(relative_path: &Path) -> Result<Self, SelectorBoundaryError> {
        Self::bind_beneath(Path::new("/"), relative_path, ROOT_UID)
    }

    #[cfg(test)]
    fn bind_path(path: &Path, expected_uid: u32) -> Result<Self, SelectorBoundaryError> {
        let parent_path = path
            .parent()
            .ok_or(SelectorBoundaryError::ArtifactInvalid)?;
        let leaf = path
            .file_name()
            .map(OsString::from)
            .ok_or(SelectorBoundaryError::ArtifactInvalid)?;
        let parent = File::open(parent_path).map_err(io_error)?;
        Self::bind_in_parent(path, parent, leaf, expected_uid)
    }

    fn bind_beneath(
        ancestry_root: &Path,
        relative_path: &Path,
        expected_uid: u32,
    ) -> Result<Self, SelectorBoundaryError> {
        let parent_relative = relative_path
            .parent()
            .ok_or(SelectorBoundaryError::ArtifactInvalid)?;
        let leaf = relative_path
            .file_name()
            .map(OsString::from)
            .ok_or(SelectorBoundaryError::ArtifactInvalid)?;
        let root = File::open(ancestry_root).map_err(io_error)?;
        let parent = open_directory_chain(root, parent_relative, expected_uid)?;
        let path = ancestry_root.join(relative_path);
        Self::bind_in_parent(&path, parent, leaf, expected_uid)
    }

    fn bind_in_parent(
        path: &Path,
        parent: File,
        leaf: OsString,
        expected_uid: u32,
    ) -> Result<Self, SelectorBoundaryError> {
        let parent_path = path
            .parent()
            .ok_or(SelectorBoundaryError::ArtifactInvalid)?;
        validate_listener_parent(parent_path, &parent, expected_uid)?;
        match statat(&parent, Path::new(&leaf), AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => {}
            _ => return Err(SelectorBoundaryError::ArtifactInvalid),
        }
        let listener = UnixListener::bind(path).map_err(io_error)?;
        Self::from_bound(
            listener,
            parent,
            parent_path.to_path_buf(),
            leaf,
            expected_uid,
        )
        .and_then(|owned| owned.finish_setup(parent_path))
    }

    fn from_bound(
        listener: UnixListener,
        parent: File,
        parent_path: PathBuf,
        leaf: OsString,
        expected_uid: u32,
    ) -> Result<Self, SelectorBoundaryError> {
        // Without a captured pathname identity there is no safe basis for
        // unlinking after an observation failure. Retaining a fail-closed stale
        // node is preferable to removing a possible replacement.
        let path = OwnedSocketPath::capture(parent, parent_path, leaf, expected_uid)?;
        Ok(Self {
            listener,
            path,
            owned: true,
        })
    }

    fn finish_setup(self, parent_path: &Path) -> Result<Self, SelectorBoundaryError> {
        self.path.finish_setup(parent_path)?;
        Ok(self)
    }

    /// Accept one evaluator connection without interpreting its authority.
    ///
    /// The returned stream is passed to
    /// [`RootSelectorComposition::evaluate_root_connection`], which performs
    /// the required peer authentication and protocol handling.
    ///
    /// # Errors
    /// Returns a closed I/O error when the listener cannot accept a stream.
    #[cfg(test)]
    fn accept(&self) -> Result<UnixStream, SelectorBoundaryError> {
        self.path.verify()?;
        self.listener
            .accept()
            .map(|(stream, _)| stream)
            .map_err(io_error)
    }

    fn set_nonblocking(&self) -> Result<(), SelectorBoundaryError> {
        self.listener.set_nonblocking(true).map_err(io_error)
    }

    fn try_accept(&self) -> Result<Option<UnixStream>, SelectorBoundaryError> {
        self.path.verify()?;
        match self.listener.accept() {
            Ok((stream, _)) => Ok(Some(stream)),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(io_error(error)),
        }
    }

    /// Remove the exact owned socket and consume the listener.
    ///
    /// # Errors
    /// Returns a closed identity error if the pathname is absent or has been
    /// replaced. A replacement is never removed.
    fn close(mut self) -> Result<(), SelectorBoundaryError> {
        let result = self.remove_owned_socket();
        if result.is_ok() {
            self.owned = false;
        }
        result
    }

    fn remove_owned_socket(&self) -> Result<(), SelectorBoundaryError> {
        self.path.remove()
    }
}

impl OwnedAdministratorListener {
    fn bind() -> Result<Self, SelectorBoundaryError> {
        OwnedSelectorListener::bind_fixed(Path::new(SANDBOX_ADMIN_SOCKET_RELATIVE))
            .map(|inner| Self { inner })
    }

    fn set_nonblocking(&self) -> Result<(), SelectorBoundaryError> {
        self.inner.set_nonblocking()
    }

    fn try_accept(&self) -> Result<Option<UnixStream>, SelectorBoundaryError> {
        self.inner.try_accept()
    }

    fn verify(&self) -> Result<(), SelectorBoundaryError> {
        self.inner.path.verify()
    }
}

impl RootSelectorRuntime {
    /// Authenticate the fixed installation, start the selected provider's
    /// runtime through `port`, and expose both listeners in safe order.
    ///
    /// The runtime is started only after the selector allocated its slot and
    /// the port proved every stale runtime and recovery unit gone (ADR-069 R11
    /// §5.0). With a pending SIR1 the selector instead loads it and runs one
    /// root-owned recovery operation before any normal open (R12 §8): only
    /// its durable completion opens normally from the next SIC1. After a
    /// failed operation it exposes only the administrative listener.
    /// `apps/pos-root-selector` is the only production caller.
    ///
    /// # Errors
    /// Returns a closed boundary error unless the runtime starts and passes
    /// every selector check, provider synchronization succeeds, the
    /// administrative listener is valid first, and the evaluator listener can
    /// then be bound without replacing any existing node. With a pending SIR1,
    /// returns one unless that SIR1 is authenticated and no evaluator node
    /// exists, or when the normal open after a completed recovery fails.
    pub fn activate<P>(port: P) -> Result<Self, SelectorBoundaryError>
    where
        P: ProviderLifecyclePort + Send + Sync + 'static,
    {
        Self::activate_with(
            Arc::new(port),
            runtime_start::proc_executable_digest,
            RecoveryHost::fixed,
        )
    }

    fn activate_with(
        port: SelectorPort,
        executable_digest: runtime_start::ExecutableDigest,
        recovery_host: RecoveryHostFactory,
    ) -> Result<Self, SelectorBoundaryError> {
        let administrator = OwnedAdministratorListener::bind()?;
        open_recovery_directory()
            .and_then(|recovery_directory| {
                NormalOpen {
                    recovery_directory: Arc::new(recovery_directory),
                    port,
                    executable_digest,
                    recovery_host,
                }
                .open_installation(&administrator)
            })
            .and_then(|mode| {
                administrator
                    .verify()
                    .and_then(|()| administrator.set_nonblocking())
                    .and_then(|()| mode.set_nonblocking())
                    .map(|()| mode)
            })
            .map(|mode| Self {
                administrator,
                mode,
            })
    }

    /// Serve the fixed root-only endpoints until a listener invariant fails.
    ///
    /// Administrative transactions are serialized; evaluator connections may
    /// overlap and are fenced by the root-owned admission registry. While a
    /// SIR1 is pending, only the administrative listener is served.
    ///
    /// # Errors
    /// Returns after closing admission when a fixed listener loses its
    /// retained pathname identity or its accept loop encounters a local error.
    pub fn serve(self) -> Result<(), SelectorBoundaryError> {
        self.mode.serve(self.administrator)
    }
}

/// Selector operations exposed only to the disposable packaged-conformance
/// guest. These call the same authenticated lifecycle code as production.
#[cfg(feature = "test-support")]
pub mod test_support {
    use super::{runtime_start, FixedInstallation, InstalledSelectorState, SelectorBoundaryError};

    /// Remove verified stale provider endpoints using the production selector
    /// path. The caller must first ensure the previous runtime has exited.
    ///
    /// # Errors
    /// Refuses a pending installation recovery, invalid authority, an active
    /// endpoint, or any endpoint that does not match the production stale
    /// socket checks.
    pub fn remove_stale_provider_endpoints() -> Result<(), SelectorBoundaryError> {
        InstalledSelectorState::open_fixed()
            .map_err(SelectorBoundaryError::from)
            .and_then(remove_stale_endpoints_of)
    }

    fn remove_stale_endpoints_of(
        installation: FixedInstallation,
    ) -> Result<(), SelectorBoundaryError> {
        match installation {
            FixedInstallation::Admissible(installed) => installed
                .authenticate_bootstrap()
                .map_err(SelectorBoundaryError::from)
                .and_then(|bootstrap| {
                    bootstrap
                        .admit_provider()
                        .map_err(SelectorBoundaryError::from)
                })
                .and_then(|admitted| runtime_start::remove_stale_endpoints(&admitted)),
            FixedInstallation::RecoveryPending(_) => Err(SelectorBoundaryError::ArtifactInvalid),
        }
    }

    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    mod tests {
        use super::*;
        use crate::selector::installation::tests::admitted_state;

        #[test]
        fn a_host_without_the_fixed_installation_refuses_stale_endpoint_removal() {
            assert!(remove_stale_provider_endpoints().is_err());
        }

        #[test]
        fn a_pending_recovery_refuses_stale_endpoint_removal(
        ) -> Result<(), Box<dyn std::error::Error>> {
            let result =
                remove_stale_endpoints_of(FixedInstallation::RecoveryPending(admitted_state()?));
            assert!(matches!(
                result,
                Err(SelectorBoundaryError::ArtifactInvalid)
            ));
            Ok(())
        }

        #[test]
        fn an_admissible_installation_refuses_endpoints_under_a_missing_directory(
        ) -> Result<(), Box<dyn std::error::Error>> {
            let result =
                remove_stale_endpoints_of(FixedInstallation::Admissible(admitted_state()?));
            assert!(result.is_err());
            Ok(())
        }
    }
}

/// Serve the administrative and evaluator listeners of an admitting
/// selector until a listener invariant fails or a live update is overdue,
/// then close admission and join every thread.
///
/// # Errors
/// Returns the first listener or worker failure. `Ok` means only that a live
/// update failed after its SIR1 commit and every thread stopped cleanly.
fn serve_admitting(
    administrator: &OwnedAdministratorListener,
    composition: RootSelectorComposition,
    evaluator: &OwnedSelectorListener,
) -> Result<(), SelectorBoundaryError> {
    let composition = Arc::new(composition);
    let stopped = Arc::new(AtomicBool::new(false));
    let (completed, completion) = std::sync::mpsc::channel();
    thread::scope(|scope| {
        let admin_composition = Arc::clone(&composition);
        let admin_stopped = Arc::clone(&stopped);
        let admin_completed = completed.clone();
        let admin = scope.spawn(move || {
            let result = serve_administrator(administrator, &admin_composition, &admin_stopped);
            let _send_result = admin_completed.send(result);
            result
        });

        let evaluator_composition = Arc::clone(&composition);
        let evaluator_stopped = Arc::clone(&stopped);
        let evaluator_completed = completed.clone();
        let evaluator_thread = scope.spawn(move || {
            let served = serve_evaluator(
                evaluator,
                administrator,
                &evaluator_composition,
                &evaluator_stopped,
            );
            let _send_result = evaluator_completed.send(served.listener);
            served
        });
        drop(completed);

        let first = completion.recv().map_err(selector_unavailable)?;
        // On an overdue update this join delays recovery by at most the
        // 30 s INITIAL_IO_TIMEOUT that bounds an in-flight evaluator or
        // administrative connection. Admission is already closed meanwhile.
        composition.service.admission.close()?;
        stopped.store(true, Ordering::Release);
        let admin = admin.join().map_err(selector_unavailable)?;
        let evaluator = evaluator_thread.join().map_err(selector_unavailable)?;
        let workers = evaluator.workers.join_all();
        first.and(admin).and(evaluator.listener).and(workers)
    })
}

/// Serve administrative transactions one at a time until `stopped`, or
/// until one live update is overdue.
///
/// # Errors
/// Returns the listener's error when its pathname identity is lost or
/// accepting fails. `Ok` means stopped or overdue; only the overdue case
/// returns before `stopped` is set.
fn serve_administrator(
    listener: &OwnedAdministratorListener,
    composition: &RootSelectorComposition,
    stopped: &AtomicBool,
) -> Result<(), SelectorBoundaryError> {
    while !stopped.load(Ordering::Acquire) {
        if administer_once(listener, composition)?.is_break() {
            return Ok(());
        }
    }
    Ok(())
}

/// Serve one waiting administrative connection, or sleep briefly when none
/// waits. Breaks only when that transaction's live update is overdue.
///
/// # Errors
/// Returns the listener's error when its pathname identity is lost or
/// accepting fails.
fn administer_once(
    listener: &OwnedAdministratorListener,
    composition: &RootSelectorComposition,
) -> Result<std::ops::ControlFlow<()>, SelectorBoundaryError> {
    listener.try_accept().map(|accepted| {
        accepted.map_or_else(
            || {
                thread::sleep(Duration::from_millis(10));
                std::ops::ControlFlow::Continue(())
            },
            |stream| match composition.update_installation(stream) {
                Err(InstallationUpdateError::Overdue(_)) => std::ops::ControlFlow::Break(()),
                Ok(()) | Err(InstallationUpdateError::Refused(_)) => {
                    std::ops::ControlFlow::Continue(())
                }
            },
        )
    })
}

fn serve_evaluator(
    listener: &OwnedSelectorListener,
    administrator: &OwnedAdministratorListener,
    composition: &Arc<RootSelectorComposition>,
    stopped: &AtomicBool,
) -> EvaluatorServeResult {
    let mut workers = EvaluatorWorkers::default();
    let listener =
        serve_evaluator_connections(listener, administrator, composition, stopped, &mut workers);
    EvaluatorServeResult { listener, workers }
}

fn serve_evaluator_connections(
    listener: &OwnedSelectorListener,
    administrator: &OwnedAdministratorListener,
    composition: &Arc<RootSelectorComposition>,
    stopped: &AtomicBool,
    workers: &mut EvaluatorWorkers,
) -> Result<(), SelectorBoundaryError> {
    while !stopped.load(Ordering::Acquire) {
        workers.reap_finished()?;
        administrator.verify()?;
        match listener.try_accept()? {
            Some(stream) => workers.spawn(Arc::clone(composition), stream),
            None => thread::sleep(Duration::from_millis(10)),
        }
    }
    Ok(())
}

impl Drop for OwnedSelectorListener {
    fn drop(&mut self) {
        if self.owned {
            let _cleanup_result = self.remove_owned_socket();
        }
    }
}

fn validate_listener_parent(
    path: &Path,
    parent: &File,
    expected_uid: u32,
) -> Result<(), SelectorBoundaryError> {
    validate_listener_parent_with(path, parent, expected_uid, File::metadata)
}

fn validate_listener_parent_with(
    path: &Path,
    parent: &File,
    expected_uid: u32,
    held_metadata: impl FnOnce(&File) -> std::io::Result<std::fs::Metadata>,
) -> Result<(), SelectorBoundaryError> {
    let held = held_metadata(parent).map_err(io_error)?;
    let named = std::fs::symlink_metadata(path).map_err(io_error)?;
    if !held.is_dir()
        || !named.is_dir()
        || held.uid() != expected_uid
        || held.mode() & GROUP_OR_OTHER_WRITE != 0
        || held.dev() != named.dev()
        || held.ino() != named.ino()
    {
        Err(SelectorBoundaryError::ArtifactInvalid)
    } else {
        Ok(())
    }
}

fn listener_socket_identity(
    parent: &File,
    leaf: &OsString,
    expected_uid: u32,
) -> Result<SocketIdentity, SelectorBoundaryError> {
    let (identity, mode) = named_socket(parent, leaf, expected_uid)?;
    if mode != SELECTOR_SOCKET_MODE {
        return Err(SelectorBoundaryError::ArtifactInvalid);
    }
    Ok(identity)
}

fn named_socket(
    parent: &File,
    leaf: &OsString,
    expected_uid: u32,
) -> Result<(SocketIdentity, u32), SelectorBoundaryError> {
    let metadata =
        statat(parent, Path::new(leaf), AtFlags::SYMLINK_NOFOLLOW).map_err(artifact_invalid)?;
    if FileType::from_raw_mode(metadata.st_mode) != FileType::Socket
        || metadata.st_uid != expected_uid
    {
        return Err(SelectorBoundaryError::ArtifactInvalid);
    }
    Ok((
        SocketIdentity {
            device: metadata.st_dev,
            inode: metadata.st_ino,
        },
        metadata.st_mode & 0o777,
    ))
}

fn require_same_socket(
    current: SocketIdentity,
    expected: SocketIdentity,
) -> Result<(), SelectorBoundaryError> {
    if current == expected {
        Ok(())
    } else {
        Err(SelectorBoundaryError::ArtifactInvalid)
    }
}

fn remove_matching_socket(
    parent: &File,
    leaf: &OsString,
    expected: SocketIdentity,
    expected_uid: u32,
) -> Result<(), SelectorBoundaryError> {
    let metadata =
        statat(parent, Path::new(leaf), AtFlags::SYMLINK_NOFOLLOW).map_err(artifact_invalid)?;
    if FileType::from_raw_mode(metadata.st_mode) != FileType::Socket
        || metadata.st_uid != expected_uid
    {
        return Err(SelectorBoundaryError::ArtifactInvalid);
    }
    require_same_socket(
        SocketIdentity {
            device: metadata.st_dev,
            inode: metadata.st_ino,
        },
        expected,
    )?;
    unlinkat(parent, Path::new(leaf), AtFlags::empty()).map_err(io_error)
}

impl RootSelectorComposition {
    /// Admits the provider of an authenticated state, then starts and admits
    /// its runtime.
    ///
    /// Only a state without a pending SIR1 reaches this point: the admissible
    /// installation, or the next state after a durable recovery completion.
    /// No stale unit is stopped and no runtime is started while recovery is
    /// pending (ADR-069 R12 §8).
    ///
    /// # Errors
    ///
    /// Returns a closed boundary error for invalid or unavailable
    /// installation/provider state.
    fn open(
        bootstrap: AuthenticatedSelectorBootstrap,
        opening: NormalOpen,
    ) -> Result<Self, SelectorBoundaryError> {
        let NormalOpen {
            recovery_directory,
            port,
            executable_digest,
            ..
        } = opening;
        bootstrap
            .admit_provider()
            .map_err(SelectorBoundaryError::from)
            .and_then(|admitted| {
                runtime_start::start_provider_runtime(&*port, &admitted, executable_digest).map(
                    |(transport, runtime)| Self {
                        service: RootSelectorService {
                            admission_time: SystemTime::now,
                            admission: SelectorAdmission::new(admitted, runtime),
                            transport: SelectedProviderTransport::new(transport),
                            peer_uid: ROOT_UID,
                            evaluation_namespaces: EvaluationNamespaceBindings::default(),
                            recovery_directory,
                            recovery_owner: ROOT_UID,
                            diagnostics: recovery_pending::stderr_diagnostics(),
                        },
                        updates: Mutex::new(()),
                        live_update_timeout: LIVE_UPDATE_TIMEOUT,
                        lifecycle: port,
                        executable_digest,
                    },
                )
            })
    }

    /// Evaluates one already-accepted root peer without binding any socket.
    ///
    /// # Errors
    ///
    /// Returns a closed boundary error when the stream cannot be authenticated,
    /// decoded, executed, or answered. Protocol-level failures are encoded in
    /// the selector reply where the request identity permits one.
    fn evaluate_root_connection(&self, stream: UnixStream) -> Result<(), SelectorBoundaryError> {
        self.service.handle_connection(stream)
    }

    /// Process one root-administrator SICN1/SIU1 transaction.
    ///
    /// The connection receives one challenge, may submit one framed SIU1 and
    /// write EOF, and receives the exact provider RCA1 only after durable
    /// successor publication and successor admission have completed.
    ///
    /// # Errors
    /// Returns [`InstallationUpdateError::Overdue`] when the update does not
    /// end with its successor admitted from the SIR1 commit attempt on, and
    /// [`InstallationUpdateError::Refused`] for a peer other than the
    /// service's (root in production), malformed framing, invalid authority,
    /// or an acknowledgement that cannot be delivered.
    fn update_installation(&self, mut stream: UnixStream) -> Result<(), InstallationUpdateError> {
        if !root_peer(&stream, self.service.peer_uid) {
            return Err(InstallationUpdateError::Refused(
                SelectorBoundaryError::ArtifactInvalid,
            ));
        }
        configure_update_stream(&stream)
            .and_then(|()| self.updates.lock().map_err(selector_unavailable))
            .map_err(InstallationUpdateError::Refused)
            .and_then(|_serialized| self.process_installation_update(&mut stream))
    }

    fn process_installation_update(
        &self,
        stream: &mut UnixStream,
    ) -> Result<(), InstallationUpdateError> {
        self.receive_installation_update(stream)
            .and_then(|received| {
                self.service
                    .admission
                    .close_and_snapshot()
                    .map(|admission| ClosedInstallationUpdate {
                        admission,
                        received,
                    })
            })
            .map_err(InstallationUpdateError::Refused)
            .and_then(|closed| self.prepare_closed_update(closed))
            .and_then(|closed| {
                self.service
                    .transport
                    .current()
                    .and_then(|current| {
                        current
                            .complete_committed_update(closed.committed, self.live_update_timeout)
                    })
                    .map(|completed| SynchronizedInstallationUpdate {
                        admission: closed.admission,
                        successor: completed.successor,
                        acknowledgement: completed.acknowledgement,
                        cancelled_attempt_ids: completed.cancelled_attempt_ids,
                    })
                    .map_err(InstallationUpdateError::Overdue)
            })
            // The successor SIC1 is published and SIR1 removed: a failure to
            // retire the previous generation leaves no successor admitted, so
            // the update is still overdue (R12 §9 crash row 8).
            .and_then(|synchronized| {
                self.service
                    .evaluation_namespaces
                    .retire_previous_generation()
                    .and_then(|()| self.replace_runtime(synchronized))
                    .map_err(InstallationUpdateError::Overdue)
            })
            // Only the acknowledgement is lost here; the successor is admitted.
            .and_then(|acknowledgement| {
                write_control_frame(stream, &acknowledgement)
                    .and_then(|()| stream.shutdown(std::net::Shutdown::Write).map_err(io_error))
                    .map_err(InstallationUpdateError::Refused)
            })
    }

    /// ADR-069 R11 §8.6: after a timely live update, the fenced runtime is
    /// never described again. The selector runs R11 §5.0 steps 2 to 8 for the
    /// successor: the port stops the fenced runtime and proves it unloaded,
    /// and a fresh runtime starts under a new slot. Only then does admission
    /// reopen.
    ///
    /// If any step fails, admission stays closed for the successor too and
    /// the previous generation is retired. A fresh runtime that started but
    /// cannot be admitted is stopped again through `terminate_stale_runtimes`.
    /// The acknowledgement is still returned, because the update itself is
    /// durable.
    fn replace_runtime(
        &self,
        synchronized: SynchronizedInstallationUpdate,
    ) -> Result<Vec<u8>, SelectorBoundaryError> {
        let SynchronizedInstallationUpdate {
            admission,
            successor,
            acknowledgement,
            cancelled_attempt_ids,
        } = synchronized;
        let previous = &admission.admitted;
        successor
            .admit_provider()
            .map_err(SelectorBoundaryError::from)
            .and_then(|successor| {
                runtime_start::start_provider_runtime(
                    &*self.lifecycle,
                    &successor,
                    self.executable_digest,
                )
                .and_then(|(transport, runtime)| {
                    self.service
                        .transport
                        .replace(transport)
                        .and_then(|()| {
                            self.service.admission.admit_successor(
                                previous,
                                successor,
                                runtime,
                                &cancelled_attempt_ids,
                            )
                        })
                        .inspect_err(|_| runtime_start::stop_unadmitted_runtime(&*self.lifecycle))
                })
            })
            .or_else(|_| self.service.admission.retire_previous(previous))
            .map(|()| acknowledgement)
    }

    fn receive_installation_update(
        &self,
        stream: &mut UnixStream,
    ) -> Result<ReceivedInstallationUpdate, SelectorBoundaryError> {
        self.service
            .admission
            .current()
            .and_then(|current| current.bootstrap().issue_update_challenge())
            .and_then(|challenge| {
                challenge
                    .to_canonical_cbor()
                    .map(|bytes| (challenge, bytes))
            })
            .and_then(|(challenge, bytes)| write_control_frame(stream, &bytes).map(|()| challenge))
            .and_then(|challenge| {
                read_control_frame(stream)
                    .map(|bytes| ReceivedInstallationUpdate { challenge, bytes })
            })
            .and_then(|received| require_stream_eof(stream).map(|()| received))
    }

    fn prepare_closed_update(
        &self,
        closed: ClosedInstallationUpdate,
    ) -> Result<CommittedClosedInstallationUpdate, InstallationUpdateError> {
        match prepare_live_update(
            &closed.admission,
            &self.service.recovery_directory,
            self.service.recovery_owner,
            closed.received.challenge,
            &closed.received.bytes,
        ) {
            Ok(committed) => Ok(CommittedClosedInstallationUpdate {
                admission: closed.admission,
                committed,
            }),
            Err(error) => {
                finish_failed_preparation(&self.service.admission, &closed.admission, error)
            }
        }
    }
}

fn open_recovery_directory() -> Result<File, SelectorBoundaryError> {
    let relative = Path::new(SANDBOX_RECOVERY_DIRECTORY_RELATIVE);
    let parent_relative = relative
        .parent()
        .ok_or(SelectorBoundaryError::ArtifactInvalid)?;
    let leaf = relative
        .file_name()
        .ok_or(SelectorBoundaryError::ArtifactInvalid)?;
    let root = File::open("/").map_err(io_error)?;
    let runtime = open_directory_chain(root, parent_relative, ROOT_UID)?;
    let created = match mkdirat(&runtime, leaf, Mode::RWXU) {
        Ok(()) => true,
        Err(rustix::io::Errno::EXIST) => false,
        Err(_) => return Err(SelectorBoundaryError::Io),
    };
    if created {
        fsync(&runtime).map_err(io_error)?;
    }
    let directory = open_directory_chain(runtime, Path::new(leaf), ROOT_UID)?;
    let metadata = directory.metadata().map_err(io_error)?;
    if metadata.mode() & 0o7777 != 0o700 {
        return Err(SelectorBoundaryError::ArtifactInvalid);
    }
    Ok(directory)
}

/// A failure before the SIR1 commit reopens previous-state admission; one
/// after it leaves admission closed and the update overdue.
fn finish_failed_preparation(
    admission: &SelectorAdmission,
    closed: &ClosedSelectorAdmission,
    error: PrepareLiveUpdateError,
) -> Result<CommittedClosedInstallationUpdate, InstallationUpdateError> {
    match error {
        PrepareLiveUpdateError::BeforeRecovery(error) => admission
            .reopen_previous(&closed.admitted)
            .and(Err(error))
            .map_err(InstallationUpdateError::Refused),
        PrepareLiveUpdateError::RecoveryPending(error) => {
            Err(InstallationUpdateError::Overdue(error))
        }
    }
}

fn configure_update_stream(stream: &UnixStream) -> Result<(), SelectorBoundaryError> {
    stream
        .set_read_timeout(Some(INITIAL_IO_TIMEOUT))
        .map_err(io_error)
        .and_then(|()| {
            stream
                .set_write_timeout(Some(INITIAL_IO_TIMEOUT))
                .map_err(io_error)
        })
}

fn prepare_live_update(
    closed: &ClosedSelectorAdmission,
    recovery_directory: &File,
    recovery_owner: u32,
    challenge: crate::selector::installation::authority::InstallationChallenge,
    update_bytes: &[u8],
) -> Result<CommittedInstallationUpdate, PrepareLiveUpdateError> {
    closed
        .admitted
        .bootstrap()
        .validate_update(challenge, update_bytes)
        .map_err(PrepareLiveUpdateError::BeforeRecovery)
        .and_then(|update| {
            InstallationRecoverySnapshot::seal(
                &closed.admitted,
                &closed.runtime,
                recovery_directory,
                recovery_owner,
                closed.live_attempt_ids.clone(),
                closed.live_attempt_ids.clone(),
            )
            .map(|snapshot| (update, snapshot))
            .map_err(PrepareLiveUpdateError::BeforeRecovery)
        })
        .and_then(|(update, snapshot)| {
            Arc::clone(&closed.admitted)
                .commit_update(update, snapshot)
                .map_err(PrepareLiveUpdateError::from)
        })
}

fn write_control_frame(stream: &mut impl Write, bytes: &[u8]) -> Result<(), SelectorBoundaryError> {
    control_framing::write_frame(stream, bytes, CONTROL_LIMIT_BYTES).map_err(control_frame_error)
}

fn read_control_frame(stream: &mut impl Read) -> Result<Vec<u8>, SelectorBoundaryError> {
    control_framing::read_frame(stream, CONTROL_LIMIT_BYTES)
        .map_err(control_frame_error)?
        .ok_or(SelectorBoundaryError::ArtifactInvalid)
}

fn require_stream_eof(stream: &mut impl Read) -> Result<(), SelectorBoundaryError> {
    control_framing::require_eof(stream).map_err(control_frame_error)
}

const fn control_frame_error(error: ControlFrameError) -> SelectorBoundaryError {
    match error {
        ControlFrameError::Invalid => SelectorBoundaryError::ArtifactInvalid,
        ControlFrameError::Io => SelectorBoundaryError::Io,
    }
}

fn synchronize_fixed_provider(
    transport: &ProviderTransport,
    admitted: &AdmittedSelectorProvider,
    ids: RevocationSynchronizationIds,
) -> Result<(), SelectorBoundaryError> {
    transport.synchronize_revocation(
        admitted.provider(),
        ids.request_id.0,
        ids.selector_nonce.0,
        INITIAL_IO_TIMEOUT,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SynchronizationRequestId([u8; 16]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SynchronizationNonce([u8; 16]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RevocationSynchronizationIds {
    request_id: SynchronizationRequestId,
    selector_nonce: SynchronizationNonce,
}

fn fresh_synchronization_ids() -> Result<RevocationSynchronizationIds, SelectorBoundaryError> {
    fresh_selector_id().and_then(|request_id| {
        fresh_selector_id().map(|selector_nonce| RevocationSynchronizationIds {
            request_id: SynchronizationRequestId(request_id),
            selector_nonce: SynchronizationNonce(selector_nonce),
        })
    })
}

trait ProviderExecutor: Sync {
    fn execute(
        &self,
        admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
        commitment: &crate::sandbox_provider_protocol::SelectorGrantCommitment,
        evaluation: &crate::evaluator_protocol::EvaluationRequest,
        spx1: &[u8],
        input: &mut dyn ReadSeek,
        watchdog: Duration,
        admission: &mut dyn ProviderRequestAdmission,
    ) -> Result<AuthenticatedProviderTerminal, ProviderTransportError>;

    fn cancel(
        &self,
        admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
        request: &SandboxCancelRequest,
        bytes: &[u8],
        accepted_spy1_digest: Option<[u8; 32]>,
        timeout: Duration,
    ) -> Result<AuthenticatedCancellation, ProviderControlError>;

    fn reconcile(
        &self,
        admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
        request: &SandboxReconcileRequest,
        bytes: &[u8],
        accepted: Option<&ReconciliationEvidenceFields>,
        timeout: Duration,
    ) -> Result<AuthenticatedReconciliation, ProviderControlError>;
}

/// The transport of the runtime the selector admitted last. A timely live
/// update replaces it together with the runtime (ADR-069 R11 §8.6).
struct SelectedProviderTransport(RwLock<Arc<ProviderTransport>>);

impl SelectedProviderTransport {
    fn new(transport: ProviderTransport) -> Self {
        Self(RwLock::new(Arc::new(transport)))
    }

    fn current(&self) -> Result<Arc<ProviderTransport>, SelectorBoundaryError> {
        self.0
            .read()
            .map(|current| Arc::clone(&current))
            .map_err(selector_unavailable)
    }

    fn replace(&self, transport: ProviderTransport) -> Result<(), SelectorBoundaryError> {
        let mut current = self.0.write().map_err(selector_unavailable)?;
        *current = Arc::new(transport);
        drop(current);
        Ok(())
    }
}

impl ProviderExecutor for SelectedProviderTransport {
    fn execute(
        &self,
        admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
        commitment: &crate::sandbox_provider_protocol::SelectorGrantCommitment,
        evaluation: &crate::evaluator_protocol::EvaluationRequest,
        spx1: &[u8],
        input: &mut dyn ReadSeek,
        watchdog: Duration,
        admission: &mut dyn ProviderRequestAdmission,
    ) -> Result<AuthenticatedProviderTerminal, ProviderTransportError> {
        self.current()
            .map_err(|_| ProviderTransportError::BeforeAdmission)
            .and_then(|current| {
                current.execute_staged(
                    admitted, commitment, evaluation, spx1, input, watchdog, admission,
                )
            })
    }

    fn cancel(
        &self,
        admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
        request: &SandboxCancelRequest,
        bytes: &[u8],
        accepted_spy1_digest: Option<[u8; 32]>,
        timeout: Duration,
    ) -> Result<AuthenticatedCancellation, ProviderControlError> {
        self.current()
            .map_err(ProviderControlError::from)
            .and_then(|current| {
                current.cancel(admitted, request, bytes, accepted_spy1_digest, timeout)
            })
    }

    fn reconcile(
        &self,
        admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
        request: &SandboxReconcileRequest,
        bytes: &[u8],
        accepted: Option<&ReconciliationEvidenceFields>,
        timeout: Duration,
    ) -> Result<AuthenticatedReconciliation, ProviderControlError> {
        self.current()
            .map_err(ProviderControlError::from)
            .and_then(|current| current.reconcile(admitted, request, bytes, accepted, timeout))
    }
}

impl ProviderExecutor for ProviderTransport {
    fn execute(
        &self,
        admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
        commitment: &crate::sandbox_provider_protocol::SelectorGrantCommitment,
        evaluation: &crate::evaluator_protocol::EvaluationRequest,
        spx1: &[u8],
        input: &mut dyn ReadSeek,
        watchdog: Duration,
        admission: &mut dyn ProviderRequestAdmission,
    ) -> Result<AuthenticatedProviderTerminal, ProviderTransportError> {
        Self::execute_staged(
            self, admitted, commitment, evaluation, spx1, input, watchdog, admission,
        )
    }

    fn cancel(
        &self,
        admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
        request: &SandboxCancelRequest,
        bytes: &[u8],
        accepted_spy1_digest: Option<[u8; 32]>,
        timeout: Duration,
    ) -> Result<AuthenticatedCancellation, ProviderControlError> {
        Self::cancel(
            self,
            admitted,
            request,
            bytes,
            accepted_spy1_digest,
            timeout,
        )
    }

    fn reconcile(
        &self,
        admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
        request: &SandboxReconcileRequest,
        bytes: &[u8],
        accepted: Option<&ReconciliationEvidenceFields>,
        timeout: Duration,
    ) -> Result<AuthenticatedReconciliation, ProviderControlError> {
        Self::reconcile(self, admitted, request, bytes, accepted, timeout)
    }
}

struct RootSelectorService<T = ProviderTransport> {
    admission_time: fn() -> SystemTime,
    admission: SelectorAdmission,
    transport: T,
    peer_uid: u32,
    evaluation_namespaces: EvaluationNamespaceBindings,
    recovery_directory: Arc<File>,
    recovery_owner: u32,
    diagnostics: DiagnosticSink,
}

struct SelectorAdmission {
    state: Mutex<SelectorAdmissionState>,
    provider_entry_changed: Condvar,
}

struct SelectorAdmissionState {
    admitted: Arc<AdmittedSelectorProvider>,
    runtime: AdmittedProviderRuntime,
    open: bool,
    attempts: BTreeMap<[u8; 16], AttemptAdmissionState>,
}

impl SelectorAdmissionState {
    /// Admission is closed on exactly `previous`, and every provider-owned
    /// attempt of the fenced runtime is in the RCA1-echoed `cancelled` set.
    fn admits_successor_of(
        &self,
        previous: &Arc<AdmittedSelectorProvider>,
        cancelled: &[[u8; 16]],
    ) -> bool {
        !self.open
            && Arc::ptr_eq(&self.admitted, previous)
            && self
                .attempts
                .iter()
                .all(|(id, attempt)| !attempt.provider_owned || cancelled.contains(id))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct AttemptAdmissionState {
    active_requests: usize,
    provider_owned: bool,
    provider_retained: bool,
    provider_entries_in_progress: usize,
}

struct SelectorAdmissionLease<'a> {
    owner: &'a SelectorAdmission,
    admitted: Arc<AdmittedSelectorProvider>,
    attempt_id: [u8; 16],
}

#[cfg(test)]
struct ProviderEntryPermit<'a> {
    owner: &'a SelectorAdmission,
    attempt_id: [u8; 16],
}

struct SelectorProviderRequestAdmission<'a> {
    owner: &'a SelectorAdmission,
    admitted: Arc<AdmittedSelectorProvider>,
    attempt_id: [u8; 16],
    selected_image: SelectedSandboxImage,
    admission_time: fn() -> SystemTime,
    entry_proof: Option<VerifiedSandboxImageProof>,
    in_flight: &'a InFlightAttempt,
}

pub(crate) struct SelectedSandboxImage {
    sim1: Vec<u8>,
    pub(crate) image: AdmittedSandboxImage,
}

struct ClosedSelectorAdmission {
    admitted: Arc<AdmittedSelectorProvider>,
    runtime: AdmittedProviderRuntime,
    live_attempt_ids: Vec<[u8; 16]>,
}

impl SelectorAdmission {
    fn new(admitted: AdmittedSelectorProvider, runtime: AdmittedProviderRuntime) -> Self {
        Self {
            state: Mutex::new(SelectorAdmissionState {
                admitted: Arc::new(admitted),
                runtime,
                open: true,
                attempts: BTreeMap::new(),
            }),
            provider_entry_changed: Condvar::new(),
        }
    }

    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn for_test(admitted: AdmittedSelectorProvider) -> Result<Self, SelectorBoundaryError> {
        let runtime = ProviderRuntimeSlot::allocate(&admitted)?.bind_observed_process(1, 1)?;
        Ok(Self::new(admitted, runtime))
    }

    fn acquire(
        &self,
        attempt_id: [u8; 16],
    ) -> Result<SelectorAdmissionLease<'_>, SelectorBoundaryError> {
        if attempt_id == [0; 16] {
            return Err(SelectorBoundaryError::ArtifactInvalid);
        }
        let mut state = self.state.lock().map_err(selector_unavailable)?;
        if !state.open {
            return Err(SelectorBoundaryError::SelectorUnavailable);
        }
        if !state.attempts.contains_key(&attempt_id)
            && state.attempts.len() >= MAX_RETAINED_EVALUATION_NAMESPACES
        {
            return Err(SelectorBoundaryError::SelectorUnavailable);
        }
        state
            .attempts
            .entry(attempt_id)
            .or_default()
            .active_requests += 1;
        let admitted = Arc::clone(&state.admitted);
        drop(state);
        Ok(SelectorAdmissionLease {
            owner: self,
            admitted,
            attempt_id,
        })
    }

    fn current(&self) -> Result<Arc<AdmittedSelectorProvider>, SelectorBoundaryError> {
        let state = self.state.lock().map_err(selector_unavailable)?;
        state
            .open
            .then(|| Arc::clone(&state.admitted))
            .ok_or(SelectorBoundaryError::SelectorUnavailable)
    }

    fn close(&self) -> Result<(), SelectorBoundaryError> {
        let mut state = self.state.lock().map_err(selector_unavailable)?;
        state.open = false;
        drop(state);
        Ok(())
    }

    fn close_and_snapshot(&self) -> Result<ClosedSelectorAdmission, SelectorBoundaryError> {
        let mut state = self.state.lock().map_err(selector_unavailable)?;
        if !state.open {
            return Err(SelectorBoundaryError::SelectorUnavailable);
        }
        state.open = false;
        while state
            .attempts
            .values()
            .any(|attempt| attempt.provider_entries_in_progress != 0)
        {
            state = self
                .provider_entry_changed
                .wait(state)
                .map_err(selector_unavailable)?;
        }
        Ok(ClosedSelectorAdmission {
            admitted: Arc::clone(&state.admitted),
            runtime: state.runtime.clone(),
            live_attempt_ids: state
                .attempts
                .iter()
                .filter_map(|(id, attempt)| attempt.provider_owned.then_some(*id))
                .collect(),
        })
    }

    fn reopen_previous(
        &self,
        previous: &Arc<AdmittedSelectorProvider>,
    ) -> Result<(), SelectorBoundaryError> {
        let mut state = self.state.lock().map_err(selector_unavailable)?;
        if state.open || !Arc::ptr_eq(&state.admitted, previous) {
            return Err(SelectorBoundaryError::ArtifactInvalid);
        }
        state.open = true;
        drop(state);
        Ok(())
    }

    /// Reopen admission for the successor and its fresh runtime.
    ///
    /// ADR-069 R11 §8.6 m10: the fenced runtime may have ended provider-owned
    /// attempts that it never reconciled. Each must be in `cancelled`, the RCC1
    /// required set that the authenticated RCA1 echoes. The selector drops them,
    /// with every other entry of the previous generation, so the fresh runtime
    /// never answers one with SPE1 15; its restart reconciliation cleans their
    /// resources.
    fn admit_successor(
        &self,
        previous: &Arc<AdmittedSelectorProvider>,
        successor: AdmittedSelectorProvider,
        runtime: AdmittedProviderRuntime,
        cancelled: &[[u8; 16]],
    ) -> Result<(), SelectorBoundaryError> {
        let mut state = self.state.lock().map_err(selector_unavailable)?;
        if !state.admits_successor_of(previous, cancelled) {
            return Err(SelectorBoundaryError::ArtifactInvalid);
        }
        state.admitted = Arc::new(successor);
        state.runtime = runtime;
        state.attempts.clear();
        state.open = true;
        drop(state);
        Ok(())
    }

    fn retire_previous(
        &self,
        previous: &Arc<AdmittedSelectorProvider>,
    ) -> Result<(), SelectorBoundaryError> {
        let mut state = self.state.lock().map_err(selector_unavailable)?;
        if state.open || !Arc::ptr_eq(&state.admitted, previous) {
            return Err(SelectorBoundaryError::ArtifactInvalid);
        }
        state.attempts.clear();
        drop(state);
        Ok(())
    }

    fn release(&self, attempt_id: [u8; 16], admitted: &Arc<AdmittedSelectorProvider>) {
        let Ok(mut state) = self.lock_generation(admitted) else {
            return;
        };
        if let std::collections::btree_map::Entry::Occupied(mut entry) =
            state.attempts.entry(attempt_id)
        {
            if entry.get().active_requests == 0 {
                return;
            }
            entry.get_mut().active_requests -= 1;
            if entry.get().active_requests == 0 && !entry.get().provider_retained {
                entry.remove();
            }
        }
    }

    #[cfg(test)]
    fn begin_provider_execution(
        &self,
        attempt_id: [u8; 16],
        admitted: &Arc<AdmittedSelectorProvider>,
    ) -> Result<ProviderEntryPermit<'_>, ProviderTransportError> {
        self.start_provider_entry(attempt_id, admitted)?;
        Ok(ProviderEntryPermit {
            owner: self,
            attempt_id,
        })
    }

    fn start_provider_entry(
        &self,
        attempt_id: [u8; 16],
        admitted: &Arc<AdmittedSelectorProvider>,
    ) -> Result<(), ProviderTransportError> {
        let mut state = self.lock_generation(admitted)?;
        if !state.open {
            return Err(ProviderTransportError::BeforeAdmission);
        }
        let attempt = state
            .attempts
            .get_mut(&attempt_id)
            .ok_or(ProviderTransportError::BeforeAdmission)?;
        attempt.provider_entries_in_progress += 1;
        drop(state);
        Ok(())
    }

    fn lock_generation(
        &self,
        admitted: &Arc<AdmittedSelectorProvider>,
    ) -> Result<std::sync::MutexGuard<'_, SelectorAdmissionState>, ProviderTransportError> {
        let state = self
            .state
            .lock()
            .map_err(|_| ProviderTransportError::BeforeAdmission)?;
        if !Arc::ptr_eq(&state.admitted, admitted) {
            return Err(ProviderTransportError::BeforeAdmission);
        }
        Ok(state)
    }

    fn finish_provider_entry(&self, attempt_id: [u8; 16], entered: bool) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if let Some(attempt) = state.attempts.get_mut(&attempt_id) {
            attempt.provider_entries_in_progress -= 1;
            attempt.provider_owned |= entered;
        }
        drop(state);
        self.provider_entry_changed.notify_all();
    }

    #[cfg(test)]
    fn retain_provider_state(&self, attempt_id: [u8; 16]) -> Result<(), SelectorBoundaryError> {
        let mut state = self.state.lock().map_err(selector_unavailable)?;
        let attempt = state
            .attempts
            .get_mut(&attempt_id)
            .ok_or(SelectorBoundaryError::SelectorUnavailable)?;
        attempt.provider_owned = true;
        attempt.provider_retained = true;
        drop(state);
        Ok(())
    }

    fn finish_provider_state(
        &self,
        attempt_id: [u8; 16],
        admitted: &Arc<AdmittedSelectorProvider>,
        retained: bool,
    ) -> Result<(), SelectorBoundaryError> {
        let mut state = self.state.lock().map_err(selector_unavailable)?;
        if !Arc::ptr_eq(&state.admitted, admitted)
            || !state.open && !state.attempts.contains_key(&attempt_id)
        {
            return Ok(());
        }
        let attempt = state
            .attempts
            .get_mut(&attempt_id)
            .ok_or(SelectorBoundaryError::SelectorUnavailable)?;
        attempt.provider_owned = retained;
        attempt.provider_retained = retained;
        drop(state);
        Ok(())
    }
}

impl Drop for SelectorAdmissionLease<'_> {
    fn drop(&mut self) {
        self.owner.release(self.attempt_id, &self.admitted);
    }
}

#[cfg(test)]
impl Drop for ProviderEntryPermit<'_> {
    fn drop(&mut self) {
        self.owner.finish_provider_entry(self.attempt_id, true);
    }
}

impl SelectorAdmissionLease<'_> {
    #[cfg(test)]
    fn begin_provider_execution(&self) -> Result<ProviderEntryPermit<'_>, ProviderTransportError> {
        self.owner
            .begin_provider_execution(self.attempt_id, &self.admitted)
    }

    #[cfg(test)]
    fn retain_provider_state(&self) -> Result<(), SelectorBoundaryError> {
        self.owner.retain_provider_state(self.attempt_id)
    }

    fn finish_provider_state(&self, retained: bool) -> Result<(), SelectorBoundaryError> {
        self.owner
            .finish_provider_state(self.attempt_id, &self.admitted, retained)
    }
}

impl<'a> SelectorProviderRequestAdmission<'a> {
    fn new(
        admission: &SelectorAdmissionLease<'a>,
        selected_image: SelectedSandboxImage,
        admission_time: fn() -> SystemTime,
        in_flight: &'a InFlightAttempt,
    ) -> Self {
        Self {
            owner: admission.owner,
            admitted: Arc::clone(&admission.admitted),
            attempt_id: admission.attempt_id,
            selected_image,
            admission_time,
            entry_proof: None,
            in_flight,
        }
    }

    fn recheck_held_image(&self) -> Result<VerifiedSandboxImageProof, SelectorBoundaryError> {
        // The retained generation owns the actual installation descriptors. The
        // immutable artifact map resolves these same FDs on every entry/retry.
        admit_held_image(&self.admitted, &self.selected_image.sim1).and_then(|image| {
            (self.admission_time)()
                .duration_since(UNIX_EPOCH)
                .map_err(artifact_invalid)
                .and_then(|time| {
                    self.admitted
                        .provider()
                        .verify_image_proof(&image, time.as_secs())
                        .map_err(artifact_invalid)
                })
        })
    }
}

impl ProviderRequestAdmission for SelectorProviderRequestAdmission<'_> {
    fn begin(&mut self) -> Result<(), ProviderTransportError> {
        if self.entry_proof.is_some() {
            return Err(ProviderTransportError::BeforeAdmission);
        }
        let proof = self
            .recheck_held_image()
            .map_err(|_| ProviderTransportError::BeforeAdmission)?;
        // Snapshot identity, including APT1/TRS1/RVS1 and their epochs, is
        // immutable within this Arc. Reserve entry only if it is still current.
        self.owner
            .start_provider_entry(self.attempt_id, &self.admitted)
            .map(|()| self.entry_proof = Some(proof))
    }

    fn entered(&mut self) {
        if self.entry_proof.take().is_some() {
            self.owner.finish_provider_entry(self.attempt_id, true);
        }
    }

    fn granted(&mut self, agr1_digest: [u8; 32]) {
        self.in_flight.granted(agr1_digest);
    }
}

impl Drop for SelectorProviderRequestAdmission<'_> {
    fn drop(&mut self) {
        if self.entry_proof.take().is_some() {
            self.owner.finish_provider_entry(self.attempt_id, false);
        }
    }
}

struct StagedSelectorRequest {
    decoded: DecodedSelectorRequest,
    input: tempfile::NamedTempFile,
}

#[derive(Default)]
struct EvaluationNamespaceBindings {
    // A namespace stays bound only while a matching request is live or the
    // provider has authenticated retained state. #359 may release retained
    // bindings after its durable attempt snapshot and reconciliation proof.
    states: Mutex<BTreeMap<[u8; 14], EvaluationNamespaceState>>,
    changed: Condvar,
    #[cfg(test)]
    waiting: AtomicUsize,
}

struct EvaluationNamespaceState {
    request_digest: [u8; 32],
    live_requests: usize,
    retained: bool,
    retired: bool,
}

impl EvaluationNamespaceState {
    fn try_acquire(&mut self, request_digest: [u8; 32]) -> Option<bool> {
        if self.retired {
            return None;
        }
        if self.request_digest == request_digest {
            self.live_requests += 1;
            return Some(false);
        }
        self.retained.then_some(true)
    }

    const fn release(&mut self, provider_retained: bool) -> bool {
        self.live_requests -= 1;
        if !self.retired {
            self.retained |= provider_retained;
        }
        self.live_requests == 0 && (!self.retained || self.retired)
    }
}

struct EvaluationNamespaceExecution {
    conflict: bool,
    result: Result<AuthenticatedProviderTerminal, ProviderTransportError>,
}

#[derive(Clone, Copy)]
struct EvaluationNamespaceLease {
    namespace: [u8; 14],
    request_digest: [u8; 32],
    conflict: bool,
}

impl EvaluationNamespaceBindings {
    fn retire_previous_generation(&self) -> Result<(), SelectorBoundaryError> {
        let mut states = self.states.lock().map_err(selector_unavailable)?;
        states.retain(|_, state| {
            state.retired = true;
            state.retained = false;
            state.live_requests != 0
        });
        drop(states);
        self.changed.notify_all();
        Ok(())
    }

    /// Run `execute` under the request's namespace lease and release the lease
    /// with its outcome. A panic in `execute` does not release the lease; the
    /// panic is fatal for the connection handler, so that case is moot.
    fn execute_ordered(
        &self,
        request: &crate::evaluator_protocol::EvaluationRequest,
        execute: impl FnOnce() -> Result<AuthenticatedProviderTerminal, ProviderTransportError>,
    ) -> Result<EvaluationNamespaceExecution, SelectorBoundaryError> {
        let lease = self.acquire(request)?;
        let result = execute();
        self.release(lease, provider_retains_namespace(&result))
            .map(|()| EvaluationNamespaceExecution {
                conflict: lease.conflict,
                result,
            })
    }

    fn acquire(
        &self,
        request: &crate::evaluator_protocol::EvaluationRequest,
    ) -> Result<EvaluationNamespaceLease, SelectorBoundaryError> {
        let mut namespace = [0; 14];
        namespace.copy_from_slice(&request.request_id[..14]);
        let mut states = self.states.lock().map_err(selector_unavailable)?;
        loop {
            if let Some(state) = states.get_mut(&namespace) {
                if let Some(conflict) = state.try_acquire(request.request_digest) {
                    let lease = EvaluationNamespaceLease {
                        namespace,
                        request_digest: request.request_digest,
                        conflict,
                    };
                    drop(states);
                    return Ok(lease);
                }
                #[cfg(test)]
                self.waiting.fetch_add(1, Ordering::Release);
                let waited = self.changed.wait(states);
                #[cfg(test)]
                self.waiting.fetch_sub(1, Ordering::Release);
                states = waited.map_err(selector_unavailable)?;
            } else {
                if states.len() >= MAX_RETAINED_EVALUATION_NAMESPACES {
                    drop(states);
                    return Err(SelectorBoundaryError::SelectorUnavailable);
                }
                states.insert(
                    namespace,
                    EvaluationNamespaceState {
                        request_digest: request.request_digest,
                        live_requests: 1,
                        retained: false,
                        retired: false,
                    },
                );
                let lease = EvaluationNamespaceLease {
                    namespace,
                    request_digest: request.request_digest,
                    conflict: false,
                };
                drop(states);
                return Ok(lease);
            }
        }
    }

    fn release(
        &self,
        lease: EvaluationNamespaceLease,
        provider_retained: bool,
    ) -> Result<(), SelectorBoundaryError> {
        if lease.conflict {
            return Ok(());
        }
        let mut states = self.states.lock().map_err(selector_unavailable)?;
        let remove = {
            let state = states
                .get_mut(&lease.namespace)
                .filter(|state| state.request_digest == lease.request_digest)
                .ok_or(SelectorBoundaryError::SelectorUnavailable)?;
            state.release(provider_retained)
        };
        if remove {
            states.remove(&lease.namespace);
        }
        drop(states);
        self.changed.notify_all();
        Ok(())
    }
}

fn provider_retains_namespace(
    result: &Result<AuthenticatedProviderTerminal, ProviderTransportError>,
) -> bool {
    match result {
        Ok(AuthenticatedProviderTerminal::Execution(_))
        | Err(ProviderTransportError::AfterAdmission { .. }) => true,
        Ok(AuthenticatedProviderTerminal::Error(error)) => {
            match SandboxProviderError::from_canonical_cbor(error) {
                Ok(error) => error.code == SandboxProviderErrorCode::RequestIdentityConflict,
                Err(_) => true,
            }
        }
        Err(ProviderTransportError::BeforeAdmission) => false,
    }
}

impl<T: ProviderExecutor> RootSelectorService<T> {
    fn handle_connection(&self, mut stream: UnixStream) -> Result<(), SelectorBoundaryError> {
        if !root_peer(&stream, self.peer_uid) {
            return Ok(());
        }
        stream
            .set_read_timeout(Some(INITIAL_IO_TIMEOUT))
            .map_err(io_error)?;
        stream
            .set_write_timeout(Some(INITIAL_IO_TIMEOUT))
            .map_err(io_error)?;
        let Ok(StagedSelectorRequest { decoded, mut input }) = read_selector_request(&mut stream)
        else {
            return write_unidentified_request_error(&mut stream);
        };
        self.handle_decoded_request(&mut stream, &decoded, input.as_file_mut())
    }

    fn handle_decoded_request(
        &self,
        stream: &mut UnixStream,
        decoded: &DecodedSelectorRequest,
        input: &mut dyn ReadSeek,
    ) -> Result<(), SelectorBoundaryError> {
        let Ok(admission) = self.admission.acquire(decoded.attempt_id) else {
            return write_provider_unavailable(stream, decoded);
        };
        let admitted = admission.admitted.as_ref();
        // Read before the admission is released: SPR1 ordinal 21 must copy
        // it (ADR-069 R9 §4.5).
        let negative_probe = admitted.provider().host_profile().negative_probe_evidence;
        let Some(requirement) = decoded.request.sandbox_requirement.as_ref() else {
            return write_policy_error(stream, decoded);
        };
        let ordinal = u16::from_be_bytes([
            decoded.provider_request_id[14],
            decoded.provider_request_id[15],
        ]);
        let resolved = match admitted
            .bootstrap()
            .resolve_installed_case(&decoded.request, ordinal)
        {
            Ok(resolved) if resolved.attempt() == &decoded.attempt => resolved,
            Ok(_) | Err(_) => return write_authority_mismatch(stream, decoded),
        };
        let io_timeout = Some(Duration::from_millis(resolved.attempt().watchdog_ms));
        stream.set_read_timeout(io_timeout).map_err(io_error)?;
        stream.set_write_timeout(io_timeout).map_err(io_error)?;
        let selected = (self.admission_time)()
            .duration_since(UNIX_EPOCH)
            .map_err(artifact_invalid)
            .and_then(|time| selected_image_and_launch(admitted, requirement, time.as_secs()));
        let Ok((image, launch)) = selected else {
            return write_policy_error(stream, decoded);
        };
        let Ok(commitment) = admitted.provider().derive_selector_grant_commitment(
            &image.image,
            &launch,
            &decoded.request,
            resolved.attempt(),
            &[],
        ) else {
            return write_authority_mismatch(stream, decoded);
        };
        let Ok(spx1) = selector_execute_bytes(admitted, decoded, &resolved) else {
            return write_authority_mismatch(stream, decoded);
        };
        self.execute_and_answer(
            stream,
            decoded,
            input,
            admission,
            PreparedExecution {
                image,
                commitment,
                spx1,
                watchdog: Duration::from_millis(resolved.attempt().watchdog_ms),
                negative_probe,
            },
        )
    }

    /// Run the provider exchange, watching the evaluator, then answer it and
    /// settle the attempt with the provider.
    fn execute_and_answer(
        &self,
        stream: &mut UnixStream,
        decoded: &DecodedSelectorRequest,
        input: &mut dyn ReadSeek,
        admission: SelectorAdmissionLease<'_>,
        prepared: PreparedExecution,
    ) -> Result<(), SelectorBoundaryError> {
        let PreparedExecution {
            image,
            commitment,
            spx1,
            watchdog,
            negative_probe,
        } = prepared;
        let admitted_provider = Arc::clone(&admission.admitted);
        let provider = admitted_provider.provider();
        let control = |agr1_digest| AttemptControl {
            transport: &self.transport,
            admitted: provider,
            attempt_id: decoded.attempt_id,
            agr1_digest,
            timeout: provider_control::control_budget(provider),
            active_wait: provider_control::run_bound(provider, watchdog),
            diagnostics: &self.diagnostics,
        };
        let in_flight = InFlightAttempt::default();
        // The same EVR1 legitimately derives one ID per selected case and exact
        // retries remain provider-idempotent. Only a namespace bound to another
        // EVR1 digest is a conflict.
        //
        // One consequence of the owner decision to cancel on an evaluator
        // drop: SCQ1 is keyed by the attempt. An evaluator that reconnects
        // with the same request joins the same provider attempt, and the
        // abandoned first connection's watcher then cancels that attempt. The
        // retry receives the cancelled terminal.
        let namespace_execution = self
            .evaluation_namespaces
            .execute_ordered(&decoded.request, || {
                // An evaluator that hangs up while the attempt runs has the
                // attempt cancelled at once (owner decision on #1503).
                execute_watched(
                    stream,
                    &in_flight,
                    |agr1_digest| control(agr1_digest).cancel(),
                    &self.diagnostics,
                    || {
                        let mut provider_requests = SelectorProviderRequestAdmission::new(
                            &admission,
                            image,
                            self.admission_time,
                            &in_flight,
                        );
                        self.transport.execute(
                            provider,
                            &commitment,
                            &decoded.request,
                            &spx1,
                            input,
                            watchdog,
                            &mut provider_requests,
                        )
                    },
                )
                .unwrap_or(Err(ProviderTransportError::BeforeAdmission))
            })
            .and_then(|execution| {
                admission.finish_provider_state(provider_retains_namespace(&execution.result))?;
                Ok(execution)
            })?;
        drop(admission);
        write_and_control(
            stream,
            decoded,
            &spx1,
            negative_probe,
            namespace_execution,
            &control,
        )
    }
}

/// What one provider exchange needs once the request was resolved.
struct PreparedExecution {
    image: SelectedSandboxImage,
    commitment: crate::sandbox_provider_protocol::SelectorGrantCommitment,
    spx1: Vec<u8>,
    watchdog: Duration,
    negative_probe: [u8; 32],
}

/// Write the evaluator's answer, close the write side so the evaluator sees
/// EOF before any control exchange, then send the control requests the
/// outcome calls for (owner decisions on #1503): SRQ1 after an authenticated
/// terminal, SCQ1 and SRQ1 after an exhausted or invalid post-AGR1 outcome.
///
/// The write shutdown must stay after `execute_watched` has joined its
/// watcher (this function runs after it returned): the selector's own write
/// shutdown, after the evaluator's half-close, raises the same `POLLHUP` as a
/// close and would cancel every normal attempt.
///
/// SRQ1 follows an authenticated terminal even when forwarding it fell back
/// to `EvidenceInvalid` or the evaluator write failed. R15 §3.5 rule 2 needs
/// only that the selector authenticated the whole response (the SPY1 it
/// holds is the one the provider retains, §3.5 and §3.6 item 1); R15 §3.4
/// never makes delivery to the evaluator a precondition. Reconciling after a
/// failed delivery releases the retained SPY1, so a later retry gets
/// `UnknownAttempt` (15); not reconciling leaves a live slot and its ELM1[8]
/// charge until the runtime is replaced (N12). The first costs a retry, the
/// second costs capacity, and the decision is for the first.
fn write_and_control<'a, T: ProviderExecutor + 'a>(
    stream: &mut UnixStream,
    decoded: &DecodedSelectorRequest,
    spx1: &[u8],
    negative_probe: [u8; 32],
    execution: EvaluationNamespaceExecution,
    control: &impl Fn([u8; 32]) -> AttemptControl<'a, T>,
) -> Result<(), SelectorBoundaryError> {
    let terminal = match execution.result {
        Ok(terminal) => terminal,
        Err(ProviderTransportError::BeforeAdmission) => {
            return write_provider_unavailable(stream, decoded);
        }
        Err(ProviderTransportError::AfterAdmission { agr1_digest, .. }) if execution.conflict => {
            return write_post_admission_provider_failure(
                stream,
                decoded,
                agr1_digest,
                PostAdmissionProviderFailure::EvidenceInvalid,
            );
        }
        Err(ProviderTransportError::AfterAdmission {
            agr1_digest,
            failure,
        }) => {
            let written =
                write_post_admission_provider_failure(stream, decoded, agr1_digest, failure);
            stream.shutdown(std::net::Shutdown::Write).ok();
            control(agr1_digest).settle_exhausted();
            return written;
        }
    };
    let reconcile = match (&terminal, execution.conflict) {
        (AuthenticatedProviderTerminal::Execution(execution), false) => Some((
            execution.agr1_digest(),
            execution.accepted_evidence(decoded.attempt_id),
        )),
        _ => None,
    };
    let written = write_provider_terminal(
        stream,
        decoded,
        spx1,
        terminal,
        execution.conflict,
        negative_probe,
    );
    if let Some((agr1_digest, accepted)) = reconcile {
        stream.shutdown(std::net::Shutdown::Write).ok();
        control(agr1_digest).reconcile(Some(&accepted));
    }
    written
}

/// `negative_probe` is the admitted HCP1's ordinal 7, which the SPR1 of an
/// execution must copy (ADR-069 R9 §4.5).
fn write_provider_terminal(
    stream: &mut UnixStream,
    decoded: &DecodedSelectorRequest,
    spx1: &[u8],
    terminal: AuthenticatedProviderTerminal,
    namespace_conflict: bool,
    negative_probe: [u8; 32],
) -> Result<(), SelectorBoundaryError> {
    if namespace_conflict {
        return write_namespace_conflict_terminal(stream, decoded, spx1, terminal);
    }
    match terminal {
        AuthenticatedProviderTerminal::Execution(mut execution) => {
            match write_authenticated_execution(
                stream,
                decoded,
                spx1,
                &mut execution,
                negative_probe,
            ) {
                Ok(()) => Ok(()),
                Err(()) => write_post_admission_provider_failure(
                    stream,
                    decoded,
                    execution.agr1_digest(),
                    PostAdmissionProviderFailure::EvidenceInvalid,
                ),
            }
        }
        AuthenticatedProviderTerminal::Error(error) => {
            write_authenticated_error(stream, decoded, spx1, &error)
        }
    }
}

fn write_namespace_conflict_terminal(
    stream: &mut UnixStream,
    decoded: &DecodedSelectorRequest,
    spx1: &[u8],
    terminal: AuthenticatedProviderTerminal,
) -> Result<(), SelectorBoundaryError> {
    match terminal {
        AuthenticatedProviderTerminal::Error(error)
            if SandboxProviderError::from_canonical_cbor(&error).is_ok_and(|error| {
                error.code == SandboxProviderErrorCode::RequestIdentityConflict
            }) =>
        {
            write_authenticated_error(stream, decoded, spx1, &error)
        }
        AuthenticatedProviderTerminal::Error(_) => write_local_error(
            stream,
            &SandboxLocalError {
                phase: SandboxLocalErrorPhase::AfterSpx1BeforeAdmission,
                operation: Some(SandboxProviderOperation::Execute),
                request_id: Some(decoded.provider_request_id),
                attempt_id: Some(decoded.attempt_id),
                agr1_digest: None,
                code: SandboxLocalErrorCode::ProviderEvidenceInvalid,
                safe_detail: None,
            },
        ),
        AuthenticatedProviderTerminal::Execution(execution) => {
            write_post_admission_provider_failure(
                stream,
                decoded,
                execution.agr1_digest(),
                PostAdmissionProviderFailure::EvidenceInvalid,
            )
        }
    }
}

pub(crate) fn selected_image_and_launch(
    admitted: &AdmittedSelectorProvider,
    requirement: &crate::evaluator_protocol::SandboxRequirement,
    admission_time: u64,
) -> Result<(SelectedSandboxImage, LaunchPolicy), SelectorBoundaryError> {
    let installed = admitted.bootstrap().installed();
    read_installed(
        installed,
        InstallationObjectKind::IMAGE_MANIFEST,
        requirement.sim1_digest,
        CONTROL_ARTIFACT_LIMIT,
    )
    .and_then(|sim1| {
        admit_held_image(admitted, &sim1).map(|image| SelectedSandboxImage { sim1, image })
    })
    .and_then(|selected| {
        admitted
            .provider()
            .verify_image_proof(&selected.image, admission_time)
            .map(|_| selected)
            .map_err(artifact_invalid)
    })
    .and_then(|selected| {
        read_installed(
            installed,
            InstallationObjectKind::LAUNCH_POLICY,
            requirement.lps1_digest,
            CONTROL_ARTIFACT_LIMIT,
        )
        .map(|lps1| (selected, lps1))
    })
    .and_then(|(selected, lps1)| {
        admitted
            .provider()
            .admit_launch_policy(&lps1, &selected.image)
            .map(|launch| (selected, launch))
            .map_err(artifact_invalid)
    })
}

fn admit_held_image(
    admitted: &AdmittedSelectorProvider,
    sim1: &[u8],
) -> Result<AdmittedSandboxImage, SelectorBoundaryError> {
    SignedImageManifest::from_canonical_cbor(sim1)
        .map_err(artifact_invalid)
        .and_then(|manifest| {
            let installed = admitted.bootstrap().installed();
            let root_image = installed.artifact(
                InstallationObjectKind::ROOT_IMAGE,
                manifest.root_image_blake3_digest,
            )?;
            let executable = installed.artifact(
                InstallationObjectKind::SUBJECT_EXECUTABLE,
                manifest.executable_blake3_digest,
            )?;
            admitted
                .provider()
                .admit_image_files(
                    sim1,
                    root_image.file(),
                    executable.file(),
                    executable.object().byte_length(),
                )
                .map_err(artifact_invalid)
        })
}

fn read_installed(
    installed: &InstalledSelectorState,
    kind: InstallationObjectKind,
    identity: [u8; 32],
    limit: u64,
) -> Result<Vec<u8>, SelectorBoundaryError> {
    installed
        .artifact(kind, identity)
        .and_then(|artifact| artifact.read_control(limit))
        .map_err(SelectorBoundaryError::from)
}

fn selector_execute_bytes(
    admitted: &AdmittedSelectorProvider,
    decoded: &DecodedSelectorRequest,
    resolved: &crate::selector::installation::ResolvedInstalledCase,
) -> Result<Vec<u8>, SelectorBoundaryError> {
    fresh_selector_id()
        .and_then(|nonce| {
            crate::selector_protocol::execute_request_for_case(
                admitted,
                &decoded.request,
                resolved,
                decoded.input_descriptor(),
                u16::from_be_bytes([
                    decoded.provider_request_id[14],
                    decoded.provider_request_id[15],
                ]),
                nonce,
            )
            .map_err(SelectorBoundaryError::from)
        })
        .and_then(|request| request.to_canonical_cbor().map_err(artifact_invalid))
}

fn write_authenticated_execution(
    stream: &mut UnixStream,
    decoded: &DecodedSelectorRequest,
    spx1: &[u8],
    execution: &mut AuthenticatedProviderExecution,
    negative_probe: [u8; 32],
) -> Result<(), ()> {
    let staged = execution.with_verified_reply_output(
        |result, grant, receipt, audit_records, descriptor, reader| {
            encode_authenticated_reply(
                decoded,
                AuthenticatedSelectorReply {
                    execute_request: spx1,
                    terminal: SelectorProviderTerminal::StagedResult {
                        result,
                        grant: Some(grant),
                        receipt: Some(receipt),
                        audit_records,
                        output: Some(descriptor),
                        negative_probe,
                    },
                },
            )
            .map_err(artifact_invalid)
            .and_then(|reply| {
                write_reply_with_trailing(stream, &reply, reader, descriptor.byte_length)
            })
        },
    );
    match staged.map_err(map_to_unit_error)? {
        Some(()) => Ok(()),
        None => encode_authenticated_reply(
            decoded,
            AuthenticatedSelectorReply {
                execute_request: spx1,
                terminal: SelectorProviderTerminal::StagedResult {
                    result: execution.spy1_bytes(),
                    grant: Some(execution.agr1_bytes()),
                    receipt: Some(execution.spr1_bytes()),
                    audit_records: execution.sau1_frames(),
                    output: None,
                    negative_probe,
                },
            },
        )
        .map_err(map_to_unit_error)
        .and_then(|reply| write_reply(stream, &reply).map_err(map_to_unit_error)),
    }
}

fn write_authenticated_error(
    stream: &mut UnixStream,
    decoded: &DecodedSelectorRequest,
    spx1: &[u8],
    error: &[u8],
) -> Result<(), SelectorBoundaryError> {
    encode_authenticated_reply(
        decoded,
        AuthenticatedSelectorReply {
            execute_request: spx1,
            terminal: SelectorProviderTerminal::Error { error },
        },
    )
    .map_err(artifact_invalid)
    .and_then(|reply| write_reply(stream, &reply))
}

fn write_unidentified_request_error(stream: &mut UnixStream) -> Result<(), SelectorBoundaryError> {
    write_local_error(
        stream,
        &SandboxLocalError {
            phase: SandboxLocalErrorPhase::BeforeSpx1,
            operation: None,
            request_id: None,
            attempt_id: None,
            agr1_digest: None,
            code: SandboxLocalErrorCode::InvalidSelectorRequest,
            safe_detail: None,
        },
    )
}

fn write_policy_error(
    stream: &mut UnixStream,
    decoded: &DecodedSelectorRequest,
) -> Result<(), SelectorBoundaryError> {
    write_pre_admission_error(
        stream,
        decoded,
        SandboxLocalErrorPhase::BeforeSpx1,
        SandboxLocalErrorCode::PolicyUnavailable,
    )
}

fn write_authority_mismatch(
    stream: &mut UnixStream,
    decoded: &DecodedSelectorRequest,
) -> Result<(), SelectorBoundaryError> {
    write_pre_admission_error(
        stream,
        decoded,
        SandboxLocalErrorPhase::BeforeSpx1,
        SandboxLocalErrorCode::RequestAuthorityMismatch,
    )
}

fn write_provider_unavailable(
    stream: &mut UnixStream,
    decoded: &DecodedSelectorRequest,
) -> Result<(), SelectorBoundaryError> {
    write_pre_admission_error(
        stream,
        decoded,
        SandboxLocalErrorPhase::AfterSpx1BeforeAdmission,
        SandboxLocalErrorCode::ProviderUnavailable,
    )
}

fn write_pre_admission_error(
    stream: &mut UnixStream,
    decoded: &DecodedSelectorRequest,
    phase: SandboxLocalErrorPhase,
    code: SandboxLocalErrorCode,
) -> Result<(), SelectorBoundaryError> {
    write_local_error(
        stream,
        &SandboxLocalError {
            phase,
            operation: Some(SandboxProviderOperation::Execute),
            request_id: Some(decoded.provider_request_id),
            attempt_id: Some(decoded.attempt_id),
            agr1_digest: None,
            code,
            safe_detail: None,
        },
    )
}

fn write_post_admission_provider_failure(
    stream: &mut UnixStream,
    decoded: &DecodedSelectorRequest,
    agr1_digest: [u8; 32],
    failure: PostAdmissionProviderFailure,
) -> Result<(), SelectorBoundaryError> {
    let code = match failure {
        PostAdmissionProviderFailure::TerminalUnavailable => {
            SandboxLocalErrorCode::ProviderTerminalUnavailable
        }
        PostAdmissionProviderFailure::EvidenceInvalid => {
            SandboxLocalErrorCode::ProviderEvidenceInvalid
        }
    };
    let error = post_admission_provider_error(
        decoded.provider_request_id,
        decoded.attempt_id,
        agr1_digest,
        code,
    );
    write_local_error(stream, &error)
}

const fn post_admission_provider_error(
    request_id: [u8; 16],
    attempt_id: [u8; 16],
    agr1_digest: [u8; 32],
    code: SandboxLocalErrorCode,
) -> SandboxLocalError {
    SandboxLocalError {
        phase: SandboxLocalErrorPhase::AfterAdmission,
        operation: Some(SandboxProviderOperation::Execute),
        request_id: Some(request_id),
        attempt_id: Some(attempt_id),
        agr1_digest: Some(agr1_digest),
        code,
        safe_detail: None,
    }
}

fn write_local_error(
    stream: &mut UnixStream,
    error: &SandboxLocalError,
) -> Result<(), SelectorBoundaryError> {
    encode_local_error_reply(error)
        .map_err(artifact_invalid)
        .and_then(|reply| write_reply(stream, &reply))
}

fn write_reply(
    stream: &mut impl Write,
    reply: &EncodedSelectorReply,
) -> Result<(), SelectorBoundaryError> {
    let length = framed_control_length(reply.control.len())?;
    stream.write_all(&length.to_be_bytes()).map_err(io_error)?;
    stream.write_all(&reply.control).map_err(io_error)?;
    stream.write_all(&reply.trailing).map_err(io_error)
}

fn write_reply_with_trailing(
    stream: &mut impl Write,
    reply: &EncodedSelectorReply,
    trailing: &mut dyn Read,
    expected_length: u64,
) -> Result<(), SelectorBoundaryError> {
    let length = framed_control_length(reply.control.len())?;
    stream.write_all(&length.to_be_bytes()).map_err(io_error)?;
    stream.write_all(&reply.control).map_err(io_error)?;
    let copied = std::io::copy(
        &mut trailing.take(expected_length.saturating_add(1)),
        stream,
    )
    .map_err(io_error)?;
    (copied == expected_length)
        .then_some(())
        .ok_or(SelectorBoundaryError::ArtifactInvalid)
}

fn framed_control_length(length: usize) -> Result<u32, SelectorBoundaryError> {
    if length > CONTROL_LIMIT_BYTES {
        return Err(SelectorBoundaryError::ArtifactInvalid);
    }
    u32::try_from(length).map_err(artifact_invalid)
}

fn read_selector_request<R: Read>(stream: &mut R) -> Result<StagedSelectorRequest, ()> {
    let mut prefix = [0_u8; 4];
    stream.read_exact(&mut prefix).map_err(map_to_unit_error)?;
    let length = u32::from_be_bytes(prefix);
    if length == 0 || length > CONTROL_LIMIT {
        return Err(());
    }
    let length = usize::try_from(length).unwrap_or_default();
    let mut control = vec![0_u8; length];
    stream.read_exact(&mut control).map_err(map_to_unit_error)?;
    let mut input = tempfile::NamedTempFile::new().map_err(map_to_unit_error)?;
    let (input_length, input_digest) = stage_selector_input(stream, input.as_file_mut())?;
    input
        .as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(map_to_unit_error)?;
    decode_staged_request(&control, input.as_file_mut(), input_length, input_digest)
        .map(|decoded| StagedSelectorRequest { decoded, input })
        .map_err(map_to_unit_error)
}

fn stage_selector_input(
    input: &mut dyn Read,
    staged: &mut dyn Write,
) -> Result<(u64, [u8; 32]), ()> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.SandboxInputBytes.v1\0");
    let mut length = 0_u64;
    let mut buffer = [0; 16 * 1024];
    loop {
        let read = input.read(&mut buffer).map_err(map_to_unit_error)?;
        if read == 0 {
            return Ok((length, *hasher.finalize().as_bytes()));
        }
        length = checked_staged_input_length(length, read)?;
        hasher.update(&buffer[..read]);
        staged
            .write_all(&buffer[..read])
            .map_err(map_to_unit_error)?;
    }
}

fn checked_staged_input_length(current: u64, read: usize) -> Result<u64, ()> {
    let read = read as u64;
    let length = current.checked_add(read).ok_or(())?;
    if length > SELECTOR_INPUT_LIMIT {
        return Err(());
    }
    Ok(length)
}

fn root_peer(stream: &UnixStream, expected_uid: u32) -> bool {
    socket_peercred(stream.as_fd())
        .is_ok_and(|credentials| credentials.uid.as_raw() == expected_uid)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    mod image_files {
        //! Exercise retained image admission through the framed selector service.

        use std::os::unix::fs::FileExt as _;

        use super::*;
        use crate::selector::installation::tests::{
            admitted_state_with_image, admitted_state_with_partitions, gpt_fixture, gpt_partitions,
            refresh_header_crc, refresh_table_crc, remove_artifact, replace_image_file,
            root_selector_fixture_from_state,
        };

        fn service(
            admitted: AdmittedSelectorProvider,
        ) -> TestResult<RootSelectorService<FixedProviderExecutor>> {
            Ok(RootSelectorService {
                admission_time: fixture_admission_time,
                admission: SelectorAdmission::for_test(admitted)?,
                transport: FixedProviderExecutor(Mutex::new(Some(Err(
                    ProviderTransportError::BeforeAdmission,
                )))),
                peer_uid: fs::metadata(".")?.uid(),
                evaluation_namespaces: EvaluationNamespaceBindings::default(),
                recovery_directory: test_recovery_directory()?,
                recovery_owner: fs::metadata(".")?.uid(),
                diagnostics: recovery_pending::stderr_diagnostics(),
            })
        }

        #[test]
        fn selector_rejects_invalid_image_proofs_before_provider_execution() -> TestResult {
            use crate::selector::installation::tests::{admitted_state_with_proof, IMAGE_PROOF};

            let image = gpt_fixture("512-128")?;
            let partitions = gpt_partitions("512-128", &image)?;
            let mut bad_signature = IMAGE_PROOF.to_vec();
            *bad_signature.last_mut().ok_or("proof is empty")? ^= 1;
            let foreign_signer =
                include_bytes!("../tests/vectors/sim1-pkcs7/optional-usage-proof.der");
            for proof in [
                b"pkcs7".as_slice(),
                &bad_signature,
                foreign_signer.as_slice(),
            ] {
                let state = admitted_state_with_proof(&image, b"adapter", &partitions, proof)?;
                let (request, admitted, resolved) = root_selector_fixture_from_state(state)?;
                let service = service(admitted)?;
                assert_service_error(
                    &service,
                    &request,
                    resolved.attempt(),
                    SandboxLocalErrorCode::PolicyUnavailable,
                )?;
                assert!(service.transport.0.lock().is_ok_and(|slot| slot.is_some()));
            }
            Ok(())
        }

        #[test]
        fn selector_uses_host_time_for_image_certificate_admission() -> TestResult {
            let clocks: [fn() -> SystemTime; 3] = [
                || UNIX_EPOCH - Duration::from_secs(1),
                || UNIX_EPOCH,
                || UNIX_EPOCH + Duration::from_secs(2_200_000_000),
            ];
            for clock in clocks {
                let (request, admitted, resolved) =
                    crate::selector::installation::tests::root_selector_fixture()?;
                let mut service = service(admitted)?;
                service.admission_time = clock;
                assert_service_error(
                    &service,
                    &request,
                    resolved.attempt(),
                    SandboxLocalErrorCode::PolicyUnavailable,
                )?;
                assert!(service.transport.0.lock().is_ok_and(|slot| slot.is_some()));
            }
            Ok(())
        }

        #[test]
        fn selector_streams_multichunk_image_files_without_moving_shared_cursors() -> TestResult {
            let image = gpt_fixture("512-128")?;
            let executable = vec![0xa5; 64 * 1024 + 31];
            let state = admitted_state_with_image(&image, &executable)?;
            let (request, admitted, resolved) = root_selector_fixture_from_state(state)?;
            let mut cursors = Vec::new();
            for (kind, bytes) in [
                (InstallationObjectKind::ROOT_IMAGE, image),
                (InstallationObjectKind::SUBJECT_EXECUTABLE, executable),
            ] {
                let mut file = admitted
                    .bootstrap()
                    .installed()
                    .artifact(kind, *blake3::hash(&bytes).as_bytes())?
                    .file()
                    .try_clone()?;
                file.seek(SeekFrom::Start(3))?;
                cursors.push(file);
            }
            let service = service(admitted)?;
            assert_service_error(
                &service,
                &request,
                resolved.attempt(),
                SandboxLocalErrorCode::ProviderUnavailable,
            )?;
            // Reaching the executor proves content admission passed, even though this
            // fixture deliberately supplies no provider execution or mount evidence.
            assert!(service.transport.0.lock().is_ok_and(|slot| slot.is_none()));
            for mut file in cursors {
                assert_eq!(file.stream_position()?, 3);
            }
            Ok(())
        }

        #[test]
        fn selector_rejects_changed_truncated_or_extended_held_image_files() -> TestResult {
            for kind in [
                InstallationObjectKind::ROOT_IMAGE,
                InstallationObjectKind::SUBJECT_EXECUTABLE,
            ] {
                for mutation in ["changed", "truncated", "extended"] {
                    let image = gpt_fixture("512-128")?;
                    let executable = vec![0xa5; 64 * 1024 + 31];
                    let state = admitted_state_with_image(&image, &executable)?;
                    let (request, admitted, resolved) = root_selector_fixture_from_state(state)?;
                    let bytes = if kind == InstallationObjectKind::ROOT_IMAGE {
                        &image
                    } else {
                        &executable
                    };
                    let file = admitted
                        .bootstrap()
                        .installed()
                        .artifact(kind, *blake3::hash(bytes).as_bytes())?
                        .file();
                    let length = u64::try_from(bytes.len())?;
                    // Test files are writable only to inject corruption after SIC1
                    // admission; production installation files remain immutable.
                    match mutation {
                        "changed" => {
                            let offset = if kind == InstallationObjectKind::ROOT_IMAGE {
                                0
                            } else {
                                length - 1
                            };
                            file.write_all_at(&[0xff], offset)?;
                        }
                        "truncated" => file.set_len(length - 1)?,
                        "extended" => file.write_all_at(&[0xff], length)?,
                        _ => return Err("unknown mutation".into()),
                    }
                    let service = service(admitted)?;
                    assert_service_error(
                        &service,
                        &request,
                        resolved.attempt(),
                        SandboxLocalErrorCode::PolicyUnavailable,
                    )?;
                    assert!(service.transport.0.lock().is_ok_and(|slot| slot.is_some()));
                }
            }
            Ok(())
        }

        #[test]
        fn selector_rejects_missing_held_image_files_before_provider_entry() -> TestResult {
            let image = gpt_fixture("512-128")?;
            let executable = b"adapter";
            for (kind, bytes) in [
                (InstallationObjectKind::ROOT_IMAGE, image.as_slice()),
                (
                    InstallationObjectKind::SUBJECT_EXECUTABLE,
                    executable.as_slice(),
                ),
            ] {
                let mut state = admitted_state_with_image(&image, executable)?;
                // SIC1 normally retains these files for the installation lifetime.
                // Inject lost retention to exercise the service's fail-closed path.
                remove_artifact(&mut state, kind, *blake3::hash(bytes).as_bytes());
                let (request, admitted, resolved) = root_selector_fixture_from_state(state)?;
                let service = service(admitted)?;
                assert_service_error(
                    &service,
                    &request,
                    resolved.attempt(),
                    SandboxLocalErrorCode::PolicyUnavailable,
                )?;
                assert!(service.transport.0.lock().is_ok_and(|slot| slot.is_some()));
            }
            Ok(())
        }

        #[test]
        fn selector_rejects_unreadable_held_image_before_provider_entry() -> TestResult {
            for kind in [
                InstallationObjectKind::ROOT_IMAGE,
                InstallationObjectKind::SUBJECT_EXECUTABLE,
            ] {
                let image = gpt_fixture("512-128")?;
                let mut state = admitted_state_with_image(&image, b"adapter")?;
                let bytes = if kind == InstallationObjectKind::ROOT_IMAGE {
                    image.as_slice()
                } else {
                    b"adapter"
                };
                let mut file = tempfile::NamedTempFile::new()?;
                file.write_all(bytes)?;
                let unreadable = File::options().write(true).open(file.path())?;
                replace_image_file(
                    &mut state,
                    kind,
                    *blake3::hash(bytes).as_bytes(),
                    unreadable,
                )?;
                let (request, admitted, resolved) = root_selector_fixture_from_state(state)?;
                let service = service(admitted)?;
                assert_service_error(
                    &service,
                    &request,
                    resolved.attempt(),
                    SandboxLocalErrorCode::PolicyUnavailable,
                )?;
                assert!(service.transport.0.lock().is_ok_and(|slot| slot.is_some()));
            }
            Ok(())
        }

        fn assert_gpt_admission(
            image: &[u8],
            partitions: &[crate::sandbox_provider_protocol::PartitionDescriptor; 3],
            accepted: bool,
        ) -> TestResult {
            let state = admitted_state_with_partitions(image, b"adapter", partitions)?;
            let (request, admitted, resolved) = root_selector_fixture_from_state(state)?;
            let service = service(admitted)?;
            let expected = if accepted {
                SandboxLocalErrorCode::ProviderUnavailable
            } else {
                SandboxLocalErrorCode::PolicyUnavailable
            };
            assert_service_error(&service, &request, resolved.attempt(), expected)?;
            assert_eq!(
                service.transport.0.lock().is_ok_and(|slot| slot.is_none()),
                accepted
            );
            Ok(())
        }

        #[test]
        fn selector_accepts_independent_gpt_vectors_and_entry_extensions() -> TestResult {
            for name in [
                "512-128",
                "1024-128",
                "2048-128",
                "4096-128",
                "512-256",
                "512-131072",
            ] {
                let image = gpt_fixture(name)?;
                assert_gpt_admission(&image, &gpt_partitions(name, &image)?, true)?;
            }
            // Table position and slot order are not authority. Root remains
            // bound by its GUID and extent even when its entry moves.
            let mut image = gpt_fixture("512-128")?;
            for table in [1024, image.len() - 512 - 16384] {
                let first: [u8; 128] = image[table..table + 128].try_into()?;
                let second: [u8; 128] = image[table + 128..table + 256].try_into()?;
                image[table..table + 128].copy_from_slice(&second);
                image[table + 128..table + 256].copy_from_slice(&first);
            }
            let backup = image.len() - 512;
            refresh_table_crc(&mut image, 512, 512)?;
            refresh_table_crc(&mut image, backup, 512)?;
            assert_gpt_admission(&image, &gpt_partitions("512-128", &image)?, true)?;
            Ok(())
        }

        #[test]
        fn selector_rejects_gpt_probe_and_protective_mbr_errors() -> TestResult {
            let original = gpt_fixture("512-128")?;
            let partitions = gpt_partitions("512-128", &original)?;
            for (offset, bytes) in [
                (512, vec![0; 8]),
                (2048, b"EFI PART".to_vec()),
                (510, vec![0; 2]),
                (446, vec![0; 16]),
                (446, vec![0x80]),
                (450, vec![0x83]),
                (454, 2_u32.to_le_bytes().to_vec()),
                (458, 1_u32.to_le_bytes().to_vec()),
                (462, vec![1]),
            ] {
                let mut image = original.clone();
                image[offset..offset + bytes.len()].copy_from_slice(&bytes);
                assert_gpt_admission(&image, &partitions, false)?;
            }
            let mut unaligned = original;
            unaligned.push(0);
            assert_gpt_admission(&unaligned, &partitions, false)?;
            Ok(())
        }

        #[test]
        fn selector_rejects_gpt_header_checksums_bounds_and_divergence() -> TestResult {
            let original = gpt_fixture("512-128")?;
            let partitions = gpt_partitions("512-128", &original)?;
            let backup = original.len() - 512;
            for (field, bytes) in [
                (8, 2_u32.to_le_bytes().to_vec()),
                (12, 91_u32.to_le_bytes().to_vec()),
                (12, 513_u32.to_le_bytes().to_vec()),
                (20, 1_u32.to_le_bytes().to_vec()),
                (24, 2_u64.to_le_bytes().to_vec()),
                (32, 2_u64.to_le_bytes().to_vec()),
                (92, vec![1]),
                (56, vec![0; 16]),
                (80, 0_u32.to_le_bytes().to_vec()),
                (84, 64_u32.to_le_bytes().to_vec()),
                (84, 192_u32.to_le_bytes().to_vec()),
                (40, 400_u64.to_le_bytes().to_vec()),
                (40, 2_u64.to_le_bytes().to_vec()),
                (48, 383_u64.to_le_bytes().to_vec()),
                (48, 382_u64.to_le_bytes().to_vec()),
                (72, 1_u64.to_le_bytes().to_vec()),
                (72, 400_u64.to_le_bytes().to_vec()),
                (72, 33_u64.to_le_bytes().to_vec()),
            ] {
                let mut image = original.clone();
                image[512 + field..512 + field + bytes.len()].copy_from_slice(&bytes);
                refresh_header_crc(&mut image, 512, 512)?;
                assert_gpt_admission(&image, &partitions, false)?;
            }
            for offset in [512 + 16, backup, backup + 16] {
                let mut image = original.clone();
                image[offset] ^= 1;
                assert_gpt_admission(&image, &partitions, false)?;
            }
            // Valid backup header with a different disk identity.
            let mut image = original.clone();
            image[backup + 56] ^= 1;
            refresh_header_crc(&mut image, backup, 512)?;
            assert_gpt_admission(&image, &partitions, false)?;
            // Valid individual tables whose ignored name bytes differ.
            let mut image = original;
            image[backup - 16384 + 56] = b'x';
            refresh_table_crc(&mut image, backup, 512)?;
            assert_gpt_admission(&image, &partitions, false)?;
            Ok(())
        }

        #[test]
        fn selector_rejects_gpt_partition_mismatches_and_surplus_entries() -> TestResult {
            let original = gpt_fixture("512-128")?;
            let partitions = gpt_partitions("512-128", &original)?;
            let backup = original.len() - 512;
            for (field, bytes) in [
                (0, vec![9; 16]),
                (16, vec![9; 16]),
                (32, 1_u64.to_le_bytes().to_vec()),
                (32, 256_u64.to_le_bytes().to_vec()),
                (40, 400_u64.to_le_bytes().to_vec()),
                (32, 129_u64.to_le_bytes().to_vec()),
                (40, 254_u64.to_le_bytes().to_vec()),
                (48, 8_u64.to_le_bytes().to_vec()),
                (256, vec![0; 16]),
                (384, original[1024..1152].to_vec()),
            ] {
                let mut image = original.clone();
                for table in [1024, backup - 16384] {
                    image[table + field..table + field + bytes.len()].copy_from_slice(&bytes);
                }
                refresh_table_crc(&mut image, 512, 512)?;
                refresh_table_crc(&mut image, backup, 512)?;
                assert_gpt_admission(&image, &partitions, false)?;
            }
            // CRC failure with otherwise accepted entries.
            let mut image = original;
            image[1024 + 56] = b'x';
            assert_gpt_admission(&image, &partitions, false)?;
            // Reserved extensions must remain zero, including across chunks.
            for name in ["512-256", "512-131072"] {
                let mut image = gpt_fixture(name)?;
                let partitions = gpt_partitions(name, &image)?;
                image[1024 + 128] = 1;
                assert_gpt_admission(&image, &partitions, false)?;
            }
            Ok(())
        }

        #[test]
        fn selector_rejects_read_failure_at_each_gpt_admission_stage() -> TestResult {
            let image = gpt_fixture("512-128")?;
            let backup = u64::try_from(image.len())? - 512;
            let partitions = gpt_partitions("512-128", &image)?;
            for offset in [
                0,
                512,
                backup,
                1024,
                backup - 16384,
                partitions[0].start_bytes,
                partitions[1].start_bytes,
                partitions[2].start_bytes,
            ] {
                let state = admitted_state_with_image(&image, b"adapter")?;
                let (request, admitted, resolved) = root_selector_fixture_from_state(state)?;
                let file = admitted
                    .bootstrap()
                    .installed()
                    .artifact(
                        InstallationObjectKind::ROOT_IMAGE,
                        *blake3::hash(&image).as_bytes(),
                    )?
                    .file();
                let fault = crate::image_read_fault::ImageReadFault::new(file, offset)?;
                let service = service(admitted)?;
                assert_service_error(
                    &service,
                    &request,
                    resolved.attempt(),
                    SandboxLocalErrorCode::PolicyUnavailable,
                )?;
                assert!(fault.was_triggered()?);
                assert!(service.transport.0.lock().is_ok_and(|slot| slot.is_some()));
            }
            Ok(())
        }

        #[test]
        fn selector_binds_each_partition_digest_even_when_whole_image_matches() -> TestResult {
            let image = gpt_fixture("512-128")?;
            for ordinal in 0..3 {
                let mut partitions = gpt_partitions("512-128", &image)?;
                partitions[ordinal].content_blake3_digest = [0x99; 32];
                assert_gpt_admission(&image, &partitions, false)?;
            }
            Ok(())
        }
    }

    use std::collections::VecDeque;
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::process::Command;

    use super::*;
    use crate::selector::recovery::{
        PreviousRuntimeObservation, PreviousRuntimeTarget, RecoveryPeerLaunch,
        RecoveryPeerObservation, RecoverySlotObservation, RecoverySlotTarget,
    };
    use crate::selector::runtime_lifecycle::{
        CgroupPath, ObservationChallenge, ProviderLifecycleError, RuntimeSlotTarget,
        StaleUnitsObservation, StartedRuntimeObservation,
    };
    use crate::selector_transport_test_fixture::derived_nonce;

    const FIXTURE_ADMISSION_TIME: u64 = 1_800_000_000;

    fn fixture_admission_time() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(FIXTURE_ADMISSION_TIME)
    }

    fn test_request_admission<'a>(
        lease: &SelectorAdmissionLease<'a>,
        requirement: &crate::evaluator_protocol::SandboxRequirement,
        in_flight: &'a InFlightAttempt,
    ) -> TestResult<SelectorProviderRequestAdmission<'a>> {
        let (selected, _) =
            selected_image_and_launch(&lease.admitted, requirement, FIXTURE_ADMISSION_TIME)?;
        Ok(SelectorProviderRequestAdmission::new(
            lease,
            selected,
            fixture_admission_time,
            in_flight,
        ))
    }

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
    const PRIVILEGED_COMPOSITION_TEST: &str = "PIGLOROS_PRIVILEGED_COMPOSITION_TEST";
    const INSTALLATION_PARENT: &str = "/var/lib/pigloros";
    const RUNTIME_DIRECTORY: &str = "/run/pigloros";
    const SOCKET_MODE: u32 = 0o600;
    const COMPOSITION_WATCHDOG_MS: u64 = INITIAL_IO_TIMEOUT.as_secs() * 1_000;
    /// Test clients outwait the longest selector-side sequence (live update
    /// then successor synchronization), so a selector error reply arrives
    /// before the client's own read timeout fires.
    const CLIENT_IO_TIMEOUT: Duration = INITIAL_IO_TIMEOUT.saturating_mul(3);

    /// The test process, as a started runtime unit would report it: its own
    /// PID, start ticks and cgroup are what the selector checks for real.
    pub(super) fn own_runtime_observation(
        slot: &RuntimeSlotTarget<'_>,
    ) -> Result<StartedRuntimeObservation, ProviderLifecycleError> {
        let pid = std::num::NonZeroU64::new(u64::from(std::process::id()))
            .ok_or(ProviderLifecycleError::Contradiction)?;
        let ticks = crate::selector::runtime_lifecycle::process_start_time_ticks(pid)?;
        let cgroup = crate::selector::runtime_lifecycle::process_control_group(pid)
            .map_err(|_| ProviderLifecycleError::Contradiction)?;
        Ok(StartedRuntimeObservation::new(
            slot.challenge(),
            slot.lifecycle_scope_id(),
            pid,
            ticks,
            CgroupPath::new(&cgroup)?,
        ))
    }

    type ProviderThread = std::thread::JoinHandle<Result<(), String>>;
    type RuntimeStart = Box<dyn FnOnce() -> TestResult<Vec<ProviderThread>> + Send>;

    /// A port whose runtimes are provider threads of this process. Each start
    /// runs the next queued closure, which binds the endpoints and spawns the
    /// threads serving them; stale termination joins every running thread,
    /// as stopping the unit ends the runtime's process.
    struct InProcessProviderPort {
        starts: Mutex<VecDeque<RuntimeStart>>,
        running: Mutex<Vec<ProviderThread>>,
        outcomes: Mutex<Vec<Result<(), String>>>,
        /// The recovery operations, when this port runs a recovery peer in
        /// this process; otherwise every recovery operation is refused.
        recovery: Option<crate::selector::recovery::tests::PeerPort>,
    }

    impl InProcessProviderPort {
        const fn refusing() -> Self {
            Self {
                starts: Mutex::new(VecDeque::new()),
                running: Mutex::new(Vec::new()),
                outcomes: Mutex::new(Vec::new()),
                recovery: None,
            }
        }

        fn starting(starts: Vec<RuntimeStart>) -> Self {
            Self {
                starts: Mutex::new(starts.into()),
                ..Self::refusing()
            }
        }

        /// Run `thread` as part of the current runtime.
        fn adopt(&self, thread: ProviderThread) -> TestResult {
            self.running
                .lock()
                .map_err(|_| "provider threads poisoned")?
                .push(thread);
            Ok(())
        }

        fn stop_running(&self) -> Result<(), ProviderLifecycleError> {
            let running: Vec<_> = self
                .running
                .lock()
                .map_err(|_| ProviderLifecycleError::Unavailable)?
                .drain(..)
                .collect();
            let mut outcomes = self
                .outcomes
                .lock()
                .map_err(|_| ProviderLifecycleError::Unavailable)?;
            for thread in running {
                outcomes.push(
                    thread
                        .join()
                        .unwrap_or_else(|_| Err("provider thread panicked".to_owned())),
                );
            }
            drop(outcomes);
            Ok(())
        }

        /// Stop the last runtime and report every provider thread's outcome.
        fn finish(&self) -> TestResult {
            self.stop_running()
                .map_err(|error| format!("provider threads: {error}"))?;
            let errors: Vec<_> = self
                .outcomes
                .lock()
                .map_err(|_| "outcomes poisoned")?
                .iter()
                .filter_map(|outcome| outcome.clone().err())
                .collect();
            if errors.is_empty() {
                Ok(())
            } else {
                Err(errors.join("; ").into())
            }
        }
    }

    impl ProviderLifecyclePort for InProcessProviderPort {
        fn terminate_stale_runtimes(
            &self,
            challenge: ObservationChallenge,
            _deadline: std::time::Instant,
        ) -> Result<StaleUnitsObservation, ProviderLifecycleError> {
            let stopped = usize::from(
                !self
                    .running
                    .lock()
                    .map_err(|_| ProviderLifecycleError::Unavailable)?
                    .is_empty(),
            );
            self.stop_running()?;
            Ok(StaleUnitsObservation::new(challenge, stopped))
        }

        fn start_provider_runtime(
            &self,
            slot: &RuntimeSlotTarget<'_>,
            _deadline: std::time::Instant,
        ) -> Result<StartedRuntimeObservation, ProviderLifecycleError> {
            let start = self
                .starts
                .lock()
                .map_err(|_| ProviderLifecycleError::Unavailable)?
                .pop_front()
                .ok_or(ProviderLifecycleError::Unavailable)?;
            let threads = start().map_err(|_| ProviderLifecycleError::Unavailable)?;
            self.running
                .lock()
                .map_err(|_| ProviderLifecycleError::Unavailable)?
                .extend(threads);
            own_runtime_observation(slot)
        }

        /// Stopping the previous runtime's unit ends its threads first.
        fn terminate_previous_runtime(
            &self,
            target: &PreviousRuntimeTarget<'_>,
            deadline: std::time::Instant,
        ) -> Result<PreviousRuntimeObservation, ProviderLifecycleError> {
            self.stop_running().and_then(|()| {
                self.recovery
                    .as_ref()
                    .ok_or(ProviderLifecycleError::Unavailable)
                    .and_then(|recovery| recovery.terminate_previous_runtime(target, deadline))
            })
        }

        fn reconcile_recovery_slot(
            &self,
            target: &RecoverySlotTarget<'_>,
            deadline: std::time::Instant,
        ) -> Result<RecoverySlotObservation, ProviderLifecycleError> {
            self.recovery
                .as_ref()
                .ok_or(ProviderLifecycleError::Unavailable)
                .and_then(|recovery| recovery.reconcile_recovery_slot(target, deadline))
        }

        fn start_recovery_peer(
            &self,
            launch: &RecoveryPeerLaunch<'_>,
            deadline: std::time::Instant,
        ) -> Result<RecoveryPeerObservation, ProviderLifecycleError> {
            self.recovery
                .as_ref()
                .ok_or(ProviderLifecycleError::Unavailable)
                .and_then(|recovery| recovery.start_recovery_peer(launch, deadline))
        }
    }

    /// The narrowest test seam of the runtime checks (ADR-069 R11 §5.0 step
    /// 7). The isolated runner mounts `/var/lib` as a 64 MiB tmpfs under a
    /// 256 MiB file-size limit, so the test executable cannot be installed as
    /// the SIC1 kind-11 object. This replaces only the digest of
    /// `/proc/<pid>/exe`: it requires that file to be the running test
    /// executable and answers with the fixture's kind-11 digest. The PID,
    /// start-tick, cgroup and peer checks run unchanged, and
    /// `proc_executable_digest` itself is tested against the real test
    /// executable in `runtime_start`.
    fn test_executable_digest(
        pid: std::num::NonZeroU64,
        _length: u64,
    ) -> Result<[u8; 32], SelectorBoundaryError> {
        let running = fs::metadata(format!("/proc/{pid}/exe")).map_err(io_error)?;
        let current = std::env::current_exe()
            .and_then(fs::metadata)
            .map_err(io_error)?;
        if (running.dev(), running.ino()) == (current.dev(), current.ino()) {
            Ok(*blake3::hash(b"exact provider binary").as_bytes())
        } else {
            Err(SelectorBoundaryError::ArtifactInvalid)
        }
    }

    fn activate_in_process(
        port: Arc<InProcessProviderPort>,
    ) -> Result<RootSelectorRuntime, SelectorBoundaryError> {
        RootSelectorRuntime::activate_with(
            Arc::new(SharedPort(port)),
            test_executable_digest,
            RecoveryHost::fixed,
        )
    }

    /// Lets a test keep its port after the composition took ownership.
    struct SharedPort(Arc<InProcessProviderPort>);

    impl ProviderLifecyclePort for SharedPort {
        fn terminate_stale_runtimes(
            &self,
            challenge: ObservationChallenge,
            deadline: std::time::Instant,
        ) -> Result<StaleUnitsObservation, ProviderLifecycleError> {
            self.0.terminate_stale_runtimes(challenge, deadline)
        }

        fn start_provider_runtime(
            &self,
            slot: &RuntimeSlotTarget<'_>,
            deadline: std::time::Instant,
        ) -> Result<StartedRuntimeObservation, ProviderLifecycleError> {
            self.0.start_provider_runtime(slot, deadline)
        }
        fn terminate_previous_runtime(
            &self,
            target: &PreviousRuntimeTarget<'_>,
            deadline: std::time::Instant,
        ) -> Result<PreviousRuntimeObservation, ProviderLifecycleError> {
            self.0.terminate_previous_runtime(target, deadline)
        }

        fn reconcile_recovery_slot(
            &self,
            target: &RecoverySlotTarget<'_>,
            deadline: std::time::Instant,
        ) -> Result<RecoverySlotObservation, ProviderLifecycleError> {
            self.0.reconcile_recovery_slot(target, deadline)
        }

        fn start_recovery_peer(
            &self,
            launch: &RecoveryPeerLaunch<'_>,
            deadline: std::time::Instant,
        ) -> Result<RecoveryPeerObservation, ProviderLifecycleError> {
            self.0.start_recovery_peer(launch, deadline)
        }
    }

    #[test]
    fn the_test_executable_digest_seam_names_only_the_running_test() -> TestResult {
        let own = std::num::NonZeroU64::new(u64::from(std::process::id())).ok_or("zero pid")?;
        assert_eq!(
            test_executable_digest(own, 0)?,
            *blake3::hash(b"exact provider binary").as_bytes()
        );
        // PID 1 runs another executable, or its link is unreadable here.
        assert!(test_executable_digest(std::num::NonZeroU64::MIN, 0).is_err());
        Ok(())
    }

    fn test_recovery_directory() -> TestResult<Arc<File>> {
        let directory = tempfile::tempdir()?;
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
        Ok(Arc::new(File::open(directory.path())?))
    }

    struct ListenerTestDirectory {
        directory: tempfile::TempDir,
        socket: std::path::PathBuf,
        uid: u32,
    }

    impl ListenerTestDirectory {
        fn create() -> TestResult<Self> {
            let directory = tempfile::tempdir()?;
            fs::set_permissions(
                directory.path(),
                fs::Permissions::from_mode(SELECTOR_PARENT_MODE),
            )?;
            let uid = fs::metadata(directory.path())?.uid();
            let socket = directory.path().join("selector.sock");
            Ok(Self {
                directory,
                socket,
                uid,
            })
        }
    }

    #[test]
    fn owned_selector_listener_accepts_and_removes_only_its_socket() -> TestResult {
        assert_eq!(
            Path::new("/").join(SANDBOX_SELECTOR_SOCKET_RELATIVE),
            Path::new(crate::selector::SANDBOX_SELECTOR_SOCKET)
        );
        let fixture = ListenerTestDirectory::create()?;
        let listener = OwnedSelectorListener::bind_path(&fixture.socket, fixture.uid)?;
        let client = UnixStream::connect(&fixture.socket)?;
        let accepted = listener.accept()?;
        drop(accepted);
        drop(client);
        listener.close()?;
        assert!(!fixture.socket.exists());
        Ok(())
    }

    #[test]
    fn owned_selector_listener_rejects_a_symlink_ancestor() -> TestResult {
        let root = tempfile::tempdir()?;
        fs::set_permissions(
            root.path(),
            fs::Permissions::from_mode(SELECTOR_PARENT_MODE),
        )?;
        let uid = fs::metadata(root.path())?.uid();
        assert!(OwnedSelectorListener::bind_beneath(root.path(), Path::new(""), uid).is_err());
        assert!(OwnedSelectorListener::bind_beneath(root.path(), Path::new("."), uid).is_err());
        assert!(OwnedSelectorListener::bind_beneath(
            &root.path().join("missing"),
            Path::new("runtime/selector.sock"),
            uid,
        )
        .is_err());
        assert!(OwnedSelectorListener::bind_in_parent(
            Path::new("/"),
            File::open(root.path())?,
            OsString::from("selector.sock"),
            uid,
        )
        .is_err());
        let parent = root.path().join("runtime");
        fs::create_dir(&parent)?;
        fs::set_permissions(&parent, fs::Permissions::from_mode(SELECTOR_PARENT_MODE))?;

        let relative = Path::new("runtime/selector.sock");
        OwnedSelectorListener::bind_beneath(root.path(), relative, uid)?.close()?;

        fs::remove_dir(&parent)?;
        let replacement = root.path().join("replacement");
        fs::create_dir(&replacement)?;
        fs::set_permissions(
            &replacement,
            fs::Permissions::from_mode(SELECTOR_PARENT_MODE),
        )?;
        std::os::unix::fs::symlink("replacement", &parent)?;
        assert!(matches!(
            OwnedSelectorListener::bind_beneath(root.path(), relative, uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        Ok(())
    }

    #[test]
    fn owned_selector_listener_preserves_a_replacement_socket() -> TestResult {
        let fixture = ListenerTestDirectory::create()?;
        let listener = OwnedSelectorListener::bind_path(&fixture.socket, fixture.uid)?;
        fs::remove_file(&fixture.socket)?;
        let replacement = UnixListener::bind(&fixture.socket)?;
        fs::set_permissions(
            &fixture.socket,
            fs::Permissions::from_mode(SELECTOR_SOCKET_MODE),
        )?;
        assert!(matches!(
            listener.accept(),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        drop(listener);
        assert!(fs::symlink_metadata(&fixture.socket)?
            .file_type()
            .is_socket());
        drop(replacement);
        fs::remove_file(&fixture.socket)?;
        Ok(())
    }

    #[test]
    fn owned_selector_listener_rejects_unsafe_or_occupied_parents() -> TestResult {
        let fixture = ListenerTestDirectory::create()?;
        fs::set_permissions(fixture.directory.path(), fs::Permissions::from_mode(0o775))?;
        assert!(matches!(
            OwnedSelectorListener::bind_path(&fixture.socket, fixture.uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));

        fs::set_permissions(
            fixture.directory.path(),
            fs::Permissions::from_mode(SELECTOR_PARENT_MODE),
        )?;
        fs::write(&fixture.socket, b"occupied")?;
        assert!(matches!(
            OwnedSelectorListener::bind_path(&fixture.socket, fixture.uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));

        assert!(matches!(
            OwnedSelectorListener::bind_path(Path::new("/"), fixture.uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        let child = fixture.directory.path().join("child");
        fs::create_dir(&child)?;
        fs::set_permissions(&child, fs::Permissions::from_mode(SELECTOR_PARENT_MODE))?;
        assert!(matches!(
            OwnedSelectorListener::bind_path(&child.join(".."), fixture.uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        assert!(matches!(
            OwnedSelectorListener::bind_path(
                &fixture
                    .directory
                    .path()
                    .join("missing")
                    .join("selector.sock"),
                fixture.uid,
            ),
            Err(SelectorBoundaryError::Io)
        ));
        let long_socket = fixture.directory.path().join("s".repeat(200));
        assert!(matches!(
            OwnedSelectorListener::bind_path(&long_socket, fixture.uid),
            Err(SelectorBoundaryError::Io)
        ));
        Ok(())
    }

    #[test]
    fn listener_identity_helpers_reject_every_unsafe_shape() -> TestResult {
        let fixture = ListenerTestDirectory::create()?;
        let foreign_uid = fixture.uid ^ 1;
        let leaf = fixture
            .socket
            .file_name()
            .ok_or("socket leaf missing")?
            .to_os_string();
        let parent = File::open(fixture.directory.path())?;

        assert!(matches!(
            listener_socket_identity(&parent, &leaf, fixture.uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        fs::write(&fixture.socket, b"not a socket")?;
        assert!(matches!(
            listener_socket_identity(&parent, &leaf, fixture.uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        fs::remove_file(&fixture.socket)?;

        let listener = UnixListener::bind(&fixture.socket)?;
        fs::set_permissions(&fixture.socket, fs::Permissions::from_mode(0o644))?;
        assert!(matches!(
            listener_socket_identity(&parent, &leaf, fixture.uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        fs::set_permissions(
            &fixture.socket,
            fs::Permissions::from_mode(SELECTOR_SOCKET_MODE),
        )?;
        assert!(matches!(
            listener_socket_identity(&parent, &leaf, foreign_uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        let identity = listener_socket_identity(&parent, &leaf, fixture.uid)?;
        assert_eq!(named_socket(&parent, &leaf, fixture.uid)?.0, identity);
        assert_eq!(require_same_socket(identity, identity), Ok(()));
        assert!(matches!(
            require_same_socket(
                identity,
                SocketIdentity {
                    device: identity.device,
                    inode: identity.inode.wrapping_add(1),
                },
            ),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        assert!(matches!(
            remove_matching_socket(&parent, &leaf, identity, foreign_uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        assert!(matches!(
            remove_matching_socket(
                &parent,
                &leaf,
                SocketIdentity {
                    device: identity.device,
                    inode: identity.inode.wrapping_add(1),
                },
                fixture.uid,
            ),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        drop(listener);
        fs::remove_file(&fixture.socket)?;

        let listener = OwnedSelectorListener::bind_path(&fixture.socket, fixture.uid)?;
        fs::remove_file(&fixture.socket)?;
        fs::write(&fixture.socket, b"replacement")?;
        assert!(matches!(
            listener.close(),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        assert_eq!(fs::read(&fixture.socket)?, b"replacement");
        Ok(())
    }

    fn capture_test_listener(path: &Path, uid: u32) -> TestResult<OwnedSelectorListener> {
        let listener = UnixListener::bind(path)?;
        let parent = File::open(path.parent().ok_or("listener parent missing")?)?;
        let leaf = path
            .file_name()
            .ok_or("listener leaf missing")?
            .to_os_string();
        OwnedSelectorListener::from_bound(
            listener,
            parent,
            path.parent()
                .ok_or("listener parent missing")?
                .to_path_buf(),
            leaf,
            uid,
        )
        .map_err(Into::into)
    }

    #[test]
    fn listener_setup_and_cleanup_propagate_each_identity_failure() -> TestResult {
        let fixture = ListenerTestDirectory::create()?;

        let owned = capture_test_listener(&fixture.socket, fixture.uid)?;
        assert!(matches!(
            owned.path.finish_setup(Path::new("/different-parent")),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        owned.path.finish_setup(fixture.directory.path())?;
        owned.close()?;

        let listener = UnixListener::bind(&fixture.socket)?;
        let parent = File::open(fixture.directory.path())?;
        assert!(matches!(
            OwnedSelectorListener::from_bound(
                listener,
                parent,
                fixture.directory.path().to_path_buf(),
                OsString::from("missing.sock"),
                fixture.uid,
            ),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        fs::remove_file(&fixture.socket)?;

        let owned = capture_test_listener(&fixture.socket, fixture.uid)?;
        fs::remove_file(&fixture.socket)?;
        assert!(matches!(
            owned.finish_setup(fixture.directory.path()),
            Err(SelectorBoundaryError::Io)
        ));

        let owned = capture_test_listener(&fixture.socket, fixture.uid)?;
        fs::remove_file(&fixture.socket)?;
        fs::write(&fixture.socket, b"replacement")?;
        assert!(matches!(
            owned.finish_setup(fixture.directory.path()),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        fs::remove_file(&fixture.socket)?;

        let owned = capture_test_listener(&fixture.socket, fixture.uid)?;
        fs::remove_file(&fixture.socket)?;
        let replacement = UnixListener::bind(&fixture.socket)?;
        assert!(matches!(
            owned.finish_setup(fixture.directory.path()),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        drop(replacement);
        fs::remove_file(&fixture.socket)?;

        let owned = capture_test_listener(&fixture.socket, fixture.uid)?;
        let moved_parent = fixture.directory.path().with_extension("held");
        fs::rename(fixture.directory.path(), &moved_parent)?;
        fs::create_dir(fixture.directory.path())?;
        fs::set_permissions(
            fixture.directory.path(),
            fs::Permissions::from_mode(SELECTOR_PARENT_MODE),
        )?;
        assert!(matches!(
            owned.finish_setup(fixture.directory.path()),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        fs::remove_file(moved_parent.join("selector.sock"))?;
        fs::remove_dir(moved_parent)?;

        let listener = OwnedSelectorListener::bind_path(&fixture.socket, fixture.uid)?;
        fs::remove_file(&fixture.socket)?;
        assert!(matches!(
            listener.close(),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        Ok(())
    }

    #[test]
    fn listener_parent_validation_rejects_each_identity_boundary() -> TestResult {
        let temporary = tempfile::tempdir()?;
        let path = temporary.path().join("parent");
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(SELECTOR_PARENT_MODE))?;
        let uid = fs::metadata(&path)?.uid();
        let held = File::open(&path)?;
        assert!(matches!(
            validate_listener_parent_with(&path, &held, uid, |_| {
                Err(std::io::Error::other("injected metadata failure"))
            }),
            Err(SelectorBoundaryError::Io)
        ));
        assert!(matches!(
            validate_listener_parent(&path, &held, uid ^ 1),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        validate_listener_parent(&path, &held, uid)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o775))?;
        assert!(matches!(
            validate_listener_parent(&path, &held, uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        fs::set_permissions(&path, fs::Permissions::from_mode(SELECTOR_PARENT_MODE))?;

        let moved = temporary.path().join("held-parent");
        fs::rename(&path, &moved)?;
        assert!(matches!(
            validate_listener_parent(&path, &held, uid),
            Err(SelectorBoundaryError::Io)
        ));
        fs::write(&path, b"replacement")?;
        assert!(matches!(
            validate_listener_parent(&path, &held, uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        fs::remove_file(&path)?;
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(SELECTOR_PARENT_MODE))?;
        assert!(matches!(
            validate_listener_parent(&path, &held, uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));

        let regular = temporary.path().join("regular");
        fs::write(&regular, b"regular")?;
        let regular_file = File::open(&regular)?;
        assert!(matches!(
            validate_listener_parent(&regular, &regular_file, uid),
            Err(SelectorBoundaryError::ArtifactInvalid)
        ));
        Ok(())
    }

    #[test]
    fn evaluator_workers_are_joined_before_listener_shutdown_completes() -> TestResult {
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (joined_tx, joined_rx) = std::sync::mpsc::channel();
        let mut workers = EvaluatorWorkers::default();
        workers.handles.push(thread::spawn(move || {
            assert!(started_tx.send(()).is_ok());
            assert!(release_rx.recv().is_ok());
        }));
        started_rx.recv_timeout(Duration::from_secs(1))?;

        let joining = thread::spawn(move || {
            assert!(joined_tx.send(workers.join_all()).is_ok());
        });
        assert!(joined_rx.recv_timeout(Duration::from_millis(20)).is_err());
        release_tx.send(())?;
        joined_rx.recv_timeout(Duration::from_secs(1))??;
        joining
            .join()
            .map_err(|_| "worker-joining thread panicked")?;
        Ok(())
    }

    #[test]
    fn evaluator_workers_reap_finished_handlers_and_surface_panics() -> TestResult {
        let mut completed = EvaluatorWorkers::default();
        completed.handles.push(thread::spawn(|| {}));
        while !completed.handles[0].is_finished() {
            thread::yield_now();
        }
        completed.reap_finished()?;
        assert!(completed.handles.is_empty());

        let mut reap_panicked = EvaluatorWorkers::default();
        reap_panicked
            .handles
            .push(thread::spawn(|| std::panic::resume_unwind(Box::new(()))));
        while !reap_panicked.handles[0].is_finished() {
            thread::yield_now();
        }
        assert!(reap_panicked.reap_finished().is_err());

        let mut join_panicked = EvaluatorWorkers::default();
        join_panicked
            .handles
            .push(thread::spawn(|| std::panic::resume_unwind(Box::new(()))));
        assert!(join_panicked.join_all().is_err());
        Ok(())
    }

    struct FixedCompositionFixture {
        installation: Option<SocketIdentity>,
        runtime: Option<SocketIdentity>,
    }

    impl FixedCompositionFixture {
        fn create() -> TestResult<Self> {
            if Path::new(INSTALLATION_PARENT).exists() || Path::new(RUNTIME_DIRECTORY).exists() {
                return Err("fixed selector test paths already exist".into());
            }
            fs::create_dir(INSTALLATION_PARENT)?;
            let mut fixture = Self {
                installation: Some(path_identity(Path::new(INSTALLATION_PARENT))?),
                runtime: None,
            };
            fs::set_permissions(INSTALLATION_PARENT, fs::Permissions::from_mode(0o700))?;
            fs::create_dir(crate::selector::installation::SANDBOX_ARTIFACT_ROOT)?;
            fs::set_permissions(
                crate::selector::installation::SANDBOX_ARTIFACT_ROOT,
                fs::Permissions::from_mode(0o700),
            )?;
            fs::create_dir(RUNTIME_DIRECTORY)?;
            fixture.runtime = Some(path_identity(Path::new(RUNTIME_DIRECTORY))?);
            fs::set_permissions(RUNTIME_DIRECTORY, fs::Permissions::from_mode(0o700))?;
            Ok(fixture)
        }
    }

    impl Drop for FixedCompositionFixture {
        fn drop(&mut self) {
            remove_owned_test_tree(Path::new(RUNTIME_DIRECTORY), self.runtime);
            remove_owned_test_tree(Path::new(INSTALLATION_PARENT), self.installation);
        }
    }

    fn path_identity(path: &Path) -> TestResult<SocketIdentity> {
        let metadata = fs::symlink_metadata(path)?;
        Ok(SocketIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    fn remove_owned_test_tree(path: &Path, expected: Option<SocketIdentity>) {
        let matches = expected.is_some_and(|expected| {
            fs::symlink_metadata(path).is_ok_and(|metadata| {
                metadata.is_dir()
                    && metadata.dev() == expected.device
                    && metadata.ino() == expected.inode
            })
        });
        if matches {
            drop(fs::remove_dir_all(path));
        }
    }

    enum IsolatedCompositionRole {
        Delegated,
        ExecuteBody,
    }

    fn run_isolated_test(test_name: &str) -> TestResult {
        let runner =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/run-isolated-test.sh");
        let output = Command::new(runner)
            .arg(std::env::current_exe()?)
            .arg(test_name)
            .output()?;
        if !output.status.success() {
            return Err(format!(
                "isolated test {test_name} failed with {}:\nstdout:\n{}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
        Ok(())
    }

    fn isolated_composition_role() -> TestResult<IsolatedCompositionRole> {
        isolated_role("root_selector::tests::activated_public_composition_authenticates_sly1")
    }

    fn isolated_role(test_name: &str) -> TestResult<IsolatedCompositionRole> {
        if std::env::var_os(PRIVILEGED_COMPOSITION_TEST).is_some() {
            if rustix::process::geteuid().as_raw() != ROOT_UID {
                return Err("isolated selector composition child is not root".into());
            }
            return Ok(IsolatedCompositionRole::ExecuteBody);
        }
        run_isolated_test(test_name)?;
        Ok(IsolatedCompositionRole::Delegated)
    }

    mod admission_bounds;

    /// Held-image admission through the real public entry point, with the
    /// fixed root-owned installation staged in each rejecting state, after a
    /// snapshot open rejected for a root-verity-sig partition other than SIM1.
    #[test]
    fn held_image_admission_rejects_each_staged_installation_state() -> TestResult {
        use crate::provider_admission::tests::request_for;
        use crate::provider_admission::ProviderImageSnapshot;
        use crate::selector::installation::tests::updates::{complete_live_update, UpdateFixture};
        use crate::selector::installation::tests::{
            admitted_state_with_arguments, ddi_fixture, ddi_salt, installed_object_path,
            materialize_installation_state, materialize_root_selector_state, ImageSigning,
            IMAGE_PROOF,
        };
        use crate::selector::installation::{InstallationObjectKind, SANDBOX_ARTIFACT_ROOT};

        if matches!(
            isolated_role(
                "root_selector::tests::held_image_admission_rejects_each_staged_installation_state"
            )?,
            IsolatedCompositionRole::Delegated
        ) {
            return Ok(());
        }
        let root = Path::new(SANDBOX_ARTIFACT_ROOT);
        // SIM1's own root hash and proof verify, but its image's
        // root-verity-sig partition names systemd-repart's: open rejects.
        // The control is the next stage: the same image under the SIM1 its
        // partition names opens, as in the in-crate
        // `provider_rejects_a_signature_partition_other_than_sim1`.
        {
            let _paths = FixedCompositionFixture::create()?;
            let (image, partitions) = ddi_fixture("x86-64")?;
            let state = admitted_state_with_arguments(
                &image,
                b"adapter",
                &partitions,
                &ImageSigning::synthetic(IMAGE_PROOF),
                ddi_salt("x86-64")?,
                &[],
            )?;
            let installed = materialize_installation_state(
                root,
                &crate::selector_test_support::air_gapped_corpus()?,
                state,
            )?;
            let request = request_for(&installed)?.to_canonical_cbor()?;
            assert!(ProviderImageSnapshot::open(&request).is_err());
        }
        let _paths = FixedCompositionFixture::create()?;
        let installed = materialize_root_selector_state(root)?;
        let request = request_for(&installed)?.to_canonical_cbor()?;
        let snapshot = ProviderImageSnapshot::open(&request)?;
        let runs = snapshot.re_admission_runs();
        let admission = snapshot.admit_held_image()?;
        admission.recheck_authority()?;
        // The join and the recheck were each served by a re-admission run.
        assert_eq!(snapshot.re_admission_runs(), runs + 2);
        // Concurrent joins and rechecks on one retained admission all pass.
        let passed = std::thread::scope(|scope| {
            let joins = [(); 4].map(|()| scope.spawn(|| snapshot.admit_held_image().is_ok()));
            let rechecks = [(); 4].map(|()| scope.spawn(|| admission.recheck_authority().is_ok()));
            joins
                .into_iter()
                .chain(rechecks)
                .all(|check| check.join().unwrap_or(false))
        });
        assert!(passed);

        // Pending SIR1: the selector committed an update before sending RCU1.
        let update = UpdateFixture::at(root)?;
        let committed = update.commit_live_update()?;
        assert!(snapshot.admit_held_image().is_err());

        // Successor RVS1/APT1 installed: this snapshot's authority is stale.
        complete_live_update(committed)?;
        assert!(snapshot.admit_held_image().is_err());

        // Mutated held descriptor under unchanged, current authority.
        let current = update.admitted()?;
        let request = request_for(&current)?.to_canonical_cbor()?;
        let snapshot = ProviderImageSnapshot::open(&request)?;
        snapshot.admit_held_image()?;
        let path = installed_object_path(
            root,
            InstallationObjectKind::ROOT_IMAGE,
            snapshot.image().manifest().root_image_blake3_digest,
        )?;
        // Keep the exact bytes at the installed path so the reopened
        // installation still authenticates; only the held inode changes.
        let held = Path::new(INSTALLATION_PARENT).join("held-root-image");
        let replacement = path.with_extension("replacement");
        fs::copy(&path, &replacement)?;
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o400))?;
        fs::rename(&path, &held)?;
        fs::rename(&replacement, &path)?;
        let current = update.admitted()?;
        assert_eq!(request_for(&current)?.to_canonical_cbor()?, request);
        // Swapping the installed path alone leaves the held image admissible.
        snapshot.admit_held_image()?;
        fs::set_permissions(&held, fs::Permissions::from_mode(0o600))?;
        let writer = fs::OpenOptions::new().write(true).open(&held)?;
        std::os::unix::fs::FileExt::write_all_at(&writer, &[0xff], 0)?;
        assert!(snapshot.admit_held_image().is_err());
        // The same installation still admits through a freshly held image.
        ProviderImageSnapshot::open(&request)?.admit_held_image()?;
        Ok(())
    }

    fn serve_describe_response(
        listener: &UnixListener,
        fixture: &crate::selector_transport_test_fixture::TransportAdmissionFixture,
        provider: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
    ) -> TestResult {
        respond_to_describe(accept_test_connection(listener)?, fixture, provider)
    }

    fn respond_to_describe(
        mut stream: UnixStream,
        fixture: &crate::selector_transport_test_fixture::TransportAdmissionFixture,
        provider: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
    ) -> TestResult {
        stream.set_read_timeout(Some(INITIAL_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(INITIAL_IO_TIMEOUT))?;
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix)?;
        let length = usize::try_from(u32::from_be_bytes(prefix))?;
        let mut request = vec![0; length];
        stream.read_exact(&mut request)?;
        let mut trailing = Vec::new();
        stream.read_to_end(&mut trailing)?;
        if !trailing.is_empty() {
            return Err("describe request contained trailing bytes".into());
        }
        let response = fixture.describe_response_for_provider(&request, provider)?;
        stream.write_all(&u32::try_from(response.len())?.to_be_bytes())?;
        stream.write_all(&response)?;
        stream.shutdown(std::net::Shutdown::Write)?;

        Ok(())
    }

    fn serve_installed_describe_response(
        listener: &UnixListener,
        fixture: &crate::selector_transport_test_fixture::TransportAdmissionFixture,
    ) -> TestResult {
        let stream = accept_test_connection(listener)?;
        let root = File::open(crate::selector::installation::SANDBOX_ARTIFACT_ROOT)?;
        let admitted = InstalledSelectorState::open_at_for_test(&root)?
            .authenticate_bootstrap()?
            .admit_provider()?;
        respond_to_describe(stream, fixture, admitted.provider())
    }

    fn serve_control_response(listener: &UnixListener) -> TestResult {
        let mut stream = accept_test_connection(listener)?;
        stream.set_read_timeout(Some(INITIAL_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(INITIAL_IO_TIMEOUT))?;
        let context = read_frame(&mut stream)?;
        let update = read_frame(&mut stream)?;
        let mut trailing = Vec::new();
        stream.read_to_end(&mut trailing)?;
        if !trailing.is_empty() {
            return Err("revocation update contained trailing bytes".into());
        }
        let acknowledgement =
            crate::selector::installation::tests::updates::acknowledgement_for_control_frames(
                &context, &update,
            )?;
        write_frame(&mut stream, &acknowledgement)?;
        stream.shutdown(std::net::Shutdown::Write)?;
        Ok(())
    }

    fn accept_test_connection(listener: &UnixListener) -> TestResult<UnixStream> {
        listener.set_nonblocking(true)?;
        let deadline = std::time::Instant::now() + INITIAL_IO_TIMEOUT;
        loop {
            match listener.accept() {
                Ok((stream, _)) => return Ok(stream),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return Err("timed out waiting for provider test connection".into());
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn read_frame(stream: &mut UnixStream) -> TestResult<Vec<u8>> {
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix)?;
        let mut frame = vec![0; usize::try_from(u32::from_be_bytes(prefix))?];
        stream.read_exact(&mut frame)?;
        Ok(frame)
    }

    fn write_frame(stream: &mut UnixStream, frame: &[u8]) -> TestResult {
        stream.write_all(&u32::try_from(frame.len())?.to_be_bytes())?;
        stream.write_all(frame)?;
        Ok(())
    }

    fn output_descriptor(
        output: &[u8],
    ) -> TestResult<crate::sandbox_provider_protocol::PayloadDescriptor> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"PiglorOS.SandboxOutputBytes.v1\0");
        hasher.update(output);
        Ok(crate::sandbox_provider_protocol::PayloadDescriptor {
            byte_length: u64::try_from(output.len())?,
            digest: *hasher.finalize().as_bytes(),
        })
    }

    /// The provider's answer to the selector's SRQ1: an authenticated
    /// refusal, which the selector reports and does not retry.
    fn serve_reconcile_refusal(
        stream: &mut UnixStream,
        fixture: &crate::selector_transport_test_fixture::TransportAdmissionFixture,
        provider: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
        request: &crate::sandbox_provider_protocol::SandboxReconcileRequest,
    ) -> TestResult {
        let integer = |value: u64| ciborium::value::Value::Integer(value.into());
        let bytes = |value: &[u8]| ciborium::value::Value::Bytes(value.to_vec());
        let refusal = fixture.sign_runtime_record(
            "SPE1",
            ciborium::value::Value::Array(vec![
                ciborium::value::Value::Text("SPE1".to_owned()),
                integer(1),
                integer(3),
                bytes(&request.request.request_id),
                bytes(&request.request_digest),
                bytes(&request.attempt_id),
                integer(15),
                ciborium::value::Value::Null,
                ciborium::value::Value::Text(
                    provider.manifest().runtime_attestation_key_id.clone(),
                ),
            ]),
        )?;
        write_frame(stream, &refusal)?;
        stream.shutdown(std::net::Shutdown::Write)?;
        Ok(())
    }

    fn serve_execution_responses(
        listener: &UnixListener,
        fixture: &crate::selector_transport_test_fixture::TransportAdmissionFixture,
        provider: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
        commitment: &crate::sandbox_provider_protocol::SelectorGrantCommitment,
        responses: &[([u64; 3], bool)],
    ) -> TestResult {
        // The selector reconciles after every evaluation that was not an
        // identity conflict; its SRQ1 can reach the provider before or after
        // the next evaluation, so connections are told apart by their first
        // frame.
        let mut evaluations = responses.iter().copied();
        let mut controls = responses
            .iter()
            .filter(|(_, identity_conflict)| !identity_conflict)
            .count();
        while controls > 0 || evaluations.len() > 0 {
            let mut stream = accept_test_connection(listener)?;
            stream.set_read_timeout(Some(INITIAL_IO_TIMEOUT))?;
            stream.set_write_timeout(Some(INITIAL_IO_TIMEOUT))?;
            let first = read_frame(&mut stream)?;
            if let Ok(reconcile) =
                crate::sandbox_provider_protocol::SandboxReconcileRequest::from_canonical_cbor(
                    &first,
                )
            {
                serve_reconcile_refusal(&mut stream, fixture, provider, &reconcile)?;
                controls = controls
                    .checked_sub(1)
                    .ok_or("unexpected control request")?;
                continue;
            }
            let (epochs, identity_conflict) = evaluations.next().ok_or("unexpected evaluation")?;
            let evaluation =
                crate::evaluator_protocol::EvaluationRequest::from_canonical_cbor(&first)?;
            let spx1 = read_frame(&mut stream)?;
            // The provider independently opens SIC1; no selector proof or FD is
            // transferred by SPX1. This is image admission, not activation.
            let image = crate::provider_admission::ProviderImageSnapshot::open(&spx1)?;
            assert_eq!(image.request().to_canonical_cbor()?, spx1);
            assert_eq!(
                image.request().authority.evr1_digest,
                evaluation.request_digest
            );
            assert_eq!(
                image.image().manifest().manifest_digest,
                image.request().authority.sim1_digest
            );
            assert_eq!(
                image.launch_policy().policy_digest,
                image.request().authority.lps1_digest
            );
            // Joined to the fixed installation re-admitted after this call.
            let held = image.admit_held_image()?;
            assert!(std::ptr::eq(held.snapshot(), &raw const image));
            let carried = rustix::fs::fstat(std::os::fd::AsFd::as_fd(&held))?;
            // The fixed installation's immutable object is the same inode.
            let retained = crate::selector::installation::InstalledSelectorState::open()?
                .artifact(
                    crate::selector::installation::InstallationObjectKind::ROOT_IMAGE,
                    image.image().manifest().root_image_blake3_digest,
                )?
                .file()
                .metadata()?;
            assert_eq!(
                (carried.st_dev, carried.st_ino),
                (retained.dev(), retained.ino())
            );
            let responses = if identity_conflict {
                vec![fixture.request_identity_conflict_for(&spx1)?]
            } else {
                fixture.execution_response_for(provider, &spx1, commitment, epochs)?
            };
            let mut responses = responses.into_iter();
            write_frame(
                &mut stream,
                &responses.next().ok_or("missing initial response")?,
            )?;
            if !identity_conflict {
                let mut input_frames = Vec::new();
                stream.read_to_end(&mut input_frames)?;
                if input_frames.is_empty() {
                    return Err("provider input frames missing".into());
                }
            }
            for response in responses {
                write_frame(&mut stream, &response)?;
            }
            stream.shutdown(std::net::Shutdown::Write)?;
        }
        Ok(())
    }

    fn reject_invalid_administrator_updates(
        fixture: &crate::selector::installation::tests::updates::UpdateFixture,
        manifest_path: &Path,
    ) -> TestResult {
        let original_manifest = fs::read(manifest_path)?;
        let mut abandoned =
            UnixStream::connect(crate::selector::installation::SANDBOX_ADMIN_SOCKET)?;
        abandoned.set_read_timeout(Some(CLIENT_IO_TIMEOUT))?;
        let abandoned_challenge = read_frame(&mut abandoned)?;
        drop(abandoned);

        let mut cross_connection =
            UnixStream::connect(crate::selector::installation::SANDBOX_ADMIN_SOCKET)?;
        cross_connection.set_read_timeout(Some(CLIENT_IO_TIMEOUT))?;
        let cross_challenge = read_frame(&mut cross_connection)?;
        assert_ne!(cross_challenge, abandoned_challenge);
        let cross_update = fixture.request_from_challenge(&abandoned_challenge, None)?;
        write_frame(&mut cross_connection, &cross_update)?;
        cross_connection.shutdown(std::net::Shutdown::Write)?;
        let mut rejected = Vec::new();
        cross_connection.read_to_end(&mut rejected)?;
        assert!(rejected.is_empty());

        let mut extra_frame =
            UnixStream::connect(crate::selector::installation::SANDBOX_ADMIN_SOCKET)?;
        extra_frame.set_read_timeout(Some(CLIENT_IO_TIMEOUT))?;
        let extra_frame_challenge = read_frame(&mut extra_frame)?;
        let extra_frame_update = fixture.request_from_challenge(&extra_frame_challenge, None)?;
        write_frame(&mut extra_frame, &extra_frame_update)?;
        extra_frame.write_all(&[0])?;
        extra_frame.shutdown(std::net::Shutdown::Write)?;
        rejected.clear();
        extra_frame.read_to_end(&mut rejected)?;
        assert!(rejected.is_empty());
        assert_eq!(fs::read(manifest_path)?, original_manifest);
        Ok(())
    }

    fn apply_update_and_reject_replay(
        fixture: &crate::selector::installation::tests::updates::UpdateFixture,
    ) -> TestResult {
        let mut administrator =
            UnixStream::connect(crate::selector::installation::SANDBOX_ADMIN_SOCKET)?;
        administrator.set_read_timeout(Some(CLIENT_IO_TIMEOUT))?;
        let challenge = read_frame(&mut administrator)?;
        let siu1 = fixture.request_from_challenge(&challenge, None)?;
        write_frame(&mut administrator, &siu1)?;
        administrator.shutdown(std::net::Shutdown::Write)?;
        let acknowledgement = read_frame(&mut administrator)?;
        let mut trailing = Vec::new();
        administrator.read_to_end(&mut trailing)?;
        assert!(!acknowledgement.is_empty());
        assert!(trailing.is_empty());

        let mut stale = UnixStream::connect(crate::selector::installation::SANDBOX_ADMIN_SOCKET)?;
        stale.set_read_timeout(Some(CLIENT_IO_TIMEOUT))?;
        let successor_challenge = read_frame(&mut stale)?;
        assert_ne!(successor_challenge, challenge);
        write_frame(&mut stale, &siu1)?;
        stale.shutdown(std::net::Shutdown::Write)?;
        let mut rejected = Vec::new();
        stale.read_to_end(&mut rejected)?;
        assert!(rejected.is_empty());
        Ok(())
    }

    fn assert_current_identity_conflict(
        request: &crate::evaluator_protocol::EvaluationRequest,
        attempt: &crate::evaluator::CaseAttempt,
    ) -> TestResult {
        let mut conflicting_request = request.clone();
        conflicting_request.implementation.organization_id = Some("conflicting-owner".to_owned());
        refresh_request_digest(&mut conflicting_request)?;
        let reply = evaluate_fixed_runtime_request(&conflicting_request, attempt)?;
        assert_eq!(
            reply.observation,
            Err(crate::evaluator::AdapterError::ProtocolFailure)
        );
        assert_eq!(reply.provenance, None);
        Ok(())
    }

    fn assert_successor_rejects_stale_request(
        request: &crate::evaluator_protocol::EvaluationRequest,
        attempt: &crate::evaluator::CaseAttempt,
    ) -> TestResult {
        let reply = evaluate_fixed_runtime_request(request, attempt)?;
        assert_eq!(
            reply.observation,
            Err(crate::evaluator::AdapterError::Unavailable)
        );
        assert_eq!(reply.provenance, None);
        Ok(())
    }

    fn assert_recovery_directory_activation_failures() -> TestResult {
        let recovery_directory = Path::new("/").join(SANDBOX_RECOVERY_DIRECTORY_RELATIVE);
        fs::set_permissions(RUNTIME_DIRECTORY, fs::Permissions::from_mode(0o755))?;
        assert!(activate_in_process(Arc::new(InProcessProviderPort::refusing())).is_err());
        fs::set_permissions(RUNTIME_DIRECTORY, fs::Permissions::from_mode(0o700))?;
        if recovery_directory.try_exists()? {
            fs::remove_dir(&recovery_directory)?;
        }

        fs::write(&recovery_directory, b"occupied")?;
        assert!(activate_in_process(Arc::new(InProcessProviderPort::refusing())).is_err());
        fs::remove_file(&recovery_directory)?;
        fs::create_dir(&recovery_directory)?;
        fs::set_permissions(&recovery_directory, fs::Permissions::from_mode(0o755))?;
        assert!(activate_in_process(Arc::new(InProcessProviderPort::refusing())).is_err());
        fs::remove_dir(recovery_directory)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn activated_public_composition_authenticates_sly1() -> TestResult {
        if matches!(
            isolated_composition_role()?,
            IsolatedCompositionRole::Delegated
        ) {
            return Ok(());
        }

        let _paths = FixedCompositionFixture::create()?;
        assert_recovery_directory_activation_failures()?;
        assert!(activate_in_process(Arc::new(InProcessProviderPort::refusing())).is_err());
        assert!(!Path::new(crate::selector::SANDBOX_SELECTOR_SOCKET).exists());
        assert!(!Path::new(crate::selector::installation::SANDBOX_ADMIN_SOCKET).exists());
        let (request, admitted, resolved) = installed_composition_fixture()?;
        let update_fixture = crate::selector::installation::tests::updates::UpdateFixture::at(
            Path::new(crate::selector::installation::SANDBOX_ARTIFACT_ROOT),
        )?;
        // A crash-stale, refusing execute leaf: the selector removes it (R11
        // §5.0 step 3) before the started runtime binds the same path.
        drop(UnixListener::bind("/run/pigloros/provider-execute.sock")?);
        fs::set_permissions(
            "/run/pigloros/provider-execute.sock",
            fs::Permissions::from_mode(SOCKET_MODE),
        )?;
        let (started, started_runtime) = std::sync::mpsc::channel();
        let port = Arc::new(InProcessProviderPort::starting(vec![
            initial_runtime(&admitted, &request, &resolved, started)?,
            replacement_runtime()?,
        ]));
        assert!(!Path::new(crate::selector::SANDBOX_SELECTOR_SOCKET).exists());
        assert!(!Path::new(crate::selector::installation::SANDBOX_ADMIN_SOCKET).exists());
        let mut runtime = activate_in_process(Arc::clone(&port))?;
        let control_listener = started_runtime.recv()?;
        let SelectorMode::Admitting { composition, .. } = &mut runtime.mode else {
            return Err("the installed state is admissible".into());
        };
        composition.live_update_timeout = INITIAL_IO_TIMEOUT;
        assert!(Path::new(crate::selector::SANDBOX_SELECTOR_SOCKET).exists());
        assert!(Path::new(crate::selector::installation::SANDBOX_ADMIN_SOCKET).exists());
        let runtime = std::thread::spawn(move || runtime.serve());

        let manifest_path = Path::new(crate::selector::installation::SANDBOX_ARTIFACT_ROOT)
            .join(crate::selector::installation::MANIFEST_NAME);
        reject_invalid_administrator_updates(&update_fixture, &manifest_path)?;

        let reply = evaluate_fixed_runtime_request(&request, resolved.attempt())?;
        assert_eq!(reply.observation.as_ref().err(), None);
        assert_current_identity_conflict(&request, resolved.attempt())?;

        // Only the live update connects to the control provider, so its accept
        // clock starts here rather than at activation.
        port.adopt(std::thread::spawn(move || {
            serve_control_response(&control_listener).map_err(|error| error.to_string())
        }))?;
        let updated = apply_update_and_reject_replay(&update_fixture);
        all_succeeded([updated, port.finish()])?;
        assert!(port
            .starts
            .lock()
            .map_err(|_| "runtime starts poisoned")?
            .is_empty());
        assert_successor_rejects_stale_request(&request, resolved.attempt())?;
        fs::remove_file(crate::selector::installation::SANDBOX_ADMIN_SOCKET)?;
        assert!(runtime
            .join()
            .map_err(|_| "root selector runtime panicked")?
            .is_err());
        assert!(!Path::new(crate::selector::SANDBOX_SELECTOR_SOCKET).exists());
        assert!(!Path::new(crate::selector::installation::SANDBOX_ADMIN_SOCKET).exists());
        Ok(())
    }

    /// ADR-069 R12 §8 and I13: with a SIR1 pending, activation starts and
    /// stops no runtime, binds no evaluator pathname, and the administrative
    /// listener answers only the pending transaction's mode-1 challenge.
    #[cfg(target_os = "linux")]
    #[test]
    fn pending_recovery_activation_serves_only_the_pending_transaction() -> TestResult {
        if matches!(
            isolated_role(
                "root_selector::tests::pending_recovery_activation_serves_only_the_pending_transaction"
            )?,
            IsolatedCompositionRole::Delegated
        ) {
            return Ok(());
        }

        let _paths = FixedCompositionFixture::create()?;
        let root = Path::new(crate::selector::installation::SANDBOX_ARTIFACT_ROOT);
        drop(crate::selector::installation::tests::materialize_root_selector_state(root)?);
        let update_fixture =
            crate::selector::installation::tests::updates::UpdateFixture::at(root)?;
        let (_committed, pending_update) = update_fixture.commit_pending_update(
            Vec::new(),
            Vec::new(),
            crate::selector::installation::tests::updates::SuccessorRevocation::Nothing,
        )?;
        let recovery_record = root.join("installation-update.cbor");
        let evaluator = Path::new(crate::selector::SANDBOX_SELECTOR_SOCKET);
        let administrator = Path::new(crate::selector::installation::SANDBOX_ADMIN_SOCKET);

        let runtime = activate_in_process(Arc::new(InProcessProviderPort::refusing()))?;
        assert!(!evaluator.exists());
        assert!(administrator.exists());
        let runtime = std::thread::spawn(move || runtime.serve());

        let mut changed = pending_update.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        for update in [&pending_update, &changed, &pending_update] {
            let mut connection = UnixStream::connect(administrator)?;
            connection.set_read_timeout(Some(CLIENT_IO_TIMEOUT))?;
            let challenge =
                crate::evaluator_protocol::decode_canonical(&read_frame(&mut connection)?)?;
            let challenge = crate::evaluator_protocol::array(&challenge, 5)?;
            assert_eq!(crate::evaluator_protocol::uint(&challenge[4])?, 1);
            write_frame(&mut connection, update)?;
            connection.shutdown(std::net::Shutdown::Write)?;
            let mut reply = Vec::new();
            connection.read_to_end(&mut reply)?;
            assert!(reply.is_empty());
            assert!(recovery_record.exists());
            assert!(!evaluator.exists());
        }

        fs::remove_file(administrator)?;
        assert!(runtime
            .join()
            .map_err(|_| "root selector runtime panicked")?
            .is_err());
        assert!(!evaluator.exists());
        assert!(recovery_record.exists());

        // A SIR1 that fails authentication closes activation.
        fs::set_permissions(&recovery_record, fs::Permissions::from_mode(0o600))?;
        assert!(activate_in_process(Arc::new(InProcessProviderPort::refusing())).is_err());
        assert!(!evaluator.exists());
        Ok(())
    }

    /// ADR-069 R12 §8 M4 (owner decision on #349): a crash-stale evaluator
    /// leaf while a SIR1 is pending stops activation closed. The leaf is never
    /// unlinked and no mode-1 challenge is served.
    #[cfg(target_os = "linux")]
    #[test]
    fn pending_recovery_activation_stops_closed_on_a_stale_evaluator_leaf() -> TestResult {
        if matches!(
            isolated_role(
                "root_selector::tests::pending_recovery_activation_stops_closed_on_a_stale_evaluator_leaf"
            )?,
            IsolatedCompositionRole::Delegated
        ) {
            return Ok(());
        }

        let _paths = FixedCompositionFixture::create()?;
        let root = Path::new(crate::selector::installation::SANDBOX_ARTIFACT_ROOT);
        drop(crate::selector::installation::tests::materialize_root_selector_state(root)?);
        crate::selector::installation::tests::updates::UpdateFixture::at(root)?
            .commit_pending_update(
                Vec::new(),
                Vec::new(),
                crate::selector::installation::tests::updates::SuccessorRevocation::Nothing,
            )?;
        let recovery_record = root.join("installation-update.cbor");
        let evaluator = Path::new(crate::selector::SANDBOX_SELECTOR_SOCKET);
        let administrator = Path::new(crate::selector::installation::SANDBOX_ADMIN_SOCKET);
        drop(UnixListener::bind(evaluator)?);
        fs::set_permissions(evaluator, fs::Permissions::from_mode(SOCKET_MODE))?;
        let stale = path_identity(evaluator)?;

        assert_eq!(
            activate_in_process(Arc::new(InProcessProviderPort::refusing())).err(),
            Some(SelectorBoundaryError::ArtifactInvalid)
        );
        assert_eq!(path_identity(evaluator)?, stale);
        assert!(!administrator.exists());
        assert!(UnixStream::connect(administrator).is_err());
        assert!(recovery_record.exists());
        Ok(())
    }

    /// The cgroup2 stand-in of the isolated recovery tests: an empty
    /// directory, so every control group the in-process port reports is
    /// absent once its peer thread has ended.
    #[cfg(target_os = "linux")]
    const ISOLATED_CGROUPS: &str = "/run/pigloros/test-cgroup2";

    /// The named control group the isolated recovery peer runs in. The
    /// container's private cgroup namespace puts this process at its root
    /// `/`, which no cleanup can prove absent, so the port and the host both
    /// read the peer's control group as this unit's.
    #[cfg(target_os = "linux")]
    const ISOLATED_PEER_CGROUP: &str = "/system.slice/pigloros-recovery-peer.service";

    /// A live process's control group, read as [`ISOLATED_PEER_CGROUP`]: the
    /// process must still have a readable `/proc/<pid>/cgroup`.
    #[cfg(target_os = "linux")]
    fn isolated_peer_cgroup(pid: std::num::NonZeroU64) -> Result<String, SelectorBoundaryError> {
        crate::selector::runtime_lifecycle::process_control_group(pid)
            .map(|_| ISOLATED_PEER_CGROUP.to_owned())
    }

    /// The fixed recovery directory with the root owner, the cgroup2
    /// stand-in, the peer's named control group and the monotonic clock. The
    /// peer is a thread of this process; its control group is absent from
    /// the empty stand-in once the peer has ended.
    #[cfg(target_os = "linux")]
    fn isolated_recovery_host(
        directory: Arc<File>,
        executable_digest: runtime_start::ExecutableDigest,
    ) -> RecoveryHost {
        RecoveryHost::for_test(
            directory,
            ROOT_UID,
            (PathBuf::from(ISOLATED_CGROUPS), |_| true),
            executable_digest,
            Arc::new(std::time::Instant::now),
        )
        .with_control_group(isolated_peer_cgroup)
    }

    /// A port whose recovery peer is a thread of this process, and whose one
    /// runtime start answers the next state's `describe`.
    #[cfg(target_os = "linux")]
    fn recovering_port(refused_terminations: usize) -> TestResult<Arc<InProcessProviderPort>> {
        Ok(Arc::new(InProcessProviderPort {
            recovery: Some(
                crate::selector::recovery::tests::PeerPort::new(
                    &Path::new("/").join(SANDBOX_RECOVERY_DIRECTORY_RELATIVE),
                    crate::selector::recovery::tests::Script {
                        refused_terminations,
                        ..crate::selector::recovery::tests::Script::default()
                    },
                )
                .with_control_group(isolated_peer_cgroup),
            ),
            ..InProcessProviderPort::starting(vec![replacement_runtime()?])
        }))
    }

    /// One fixed installation with a pending SIR1; returns its exact SIU1.
    #[cfg(target_os = "linux")]
    fn pending_fixed_installation() -> TestResult<Vec<u8>> {
        let root = Path::new(crate::selector::installation::SANDBOX_ARTIFACT_ROOT);
        drop(crate::selector::installation::tests::materialize_root_selector_state(root)?);
        let (_committed, pending_update) =
            crate::selector::installation::tests::updates::UpdateFixture::at(root)?
                .commit_pending_update(
                    vec![[41; 16]],
                    vec![[41; 16]],
                    crate::selector::installation::tests::updates::SuccessorRevocation::Nothing,
                )?;
        fs::create_dir_all(ISOLATED_CGROUPS)?;
        Ok(pending_update)
    }

    /// ADR-069 R12 §8 and I12 row 2: activation with a pending SIR1 runs one
    /// recovery operation, and only its durable completion leads to a normal
    /// open from the next SIC1.
    #[cfg(target_os = "linux")]
    #[test]
    fn pending_recovery_activation_completes_before_a_normal_open() -> TestResult {
        if matches!(
            isolated_role(
                "root_selector::tests::pending_recovery_activation_completes_before_a_normal_open"
            )?,
            IsolatedCompositionRole::Delegated
        ) {
            return Ok(());
        }

        let _paths = FixedCompositionFixture::create()?;
        pending_fixed_installation()?;
        let port = recovering_port(0)?;
        let runtime = RootSelectorRuntime::activate_with(
            Arc::new(SharedPort(Arc::clone(&port))),
            test_executable_digest,
            isolated_recovery_host,
        )?;
        assert!(matches!(runtime.mode, SelectorMode::Admitting { .. }));
        assert!(Path::new(crate::selector::SANDBOX_SELECTOR_SOCKET).exists());
        let root = Path::new(crate::selector::installation::SANDBOX_ARTIFACT_ROOT);
        assert!(!root.join("installation-update.cbor").exists());
        let calls = port
            .recovery
            .as_ref()
            .map(crate::selector::recovery::tests::PeerPort::calls)
            .unwrap_or_default();
        assert_eq!(calls.len(), 4, "{calls:?}");
        drop(runtime);
        port.finish()?;
        assert!(!Path::new(crate::selector::SANDBOX_SELECTOR_SOCKET).exists());
        Ok(())
    }

    /// ADR-069 R12 §8 and I13: after a failed operation the selector stays in
    /// `RecoveryPending` with no evaluator pathname; the byte-identical SIU1
    /// runs one new operation, receives the exact RCA1 only after SIR1 is
    /// unlinked, and the selector then opens normally.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_pending_update_retry_completes_recovery_and_opens_normally() -> TestResult {
        if matches!(
            isolated_role(
                "root_selector::tests::a_pending_update_retry_completes_recovery_and_opens_normally"
            )?,
            IsolatedCompositionRole::Delegated
        ) {
            return Ok(());
        }

        let _paths = FixedCompositionFixture::create()?;
        let pending_update = pending_fixed_installation()?;
        let port = recovering_port(1)?;
        let runtime = RootSelectorRuntime::activate_with(
            Arc::new(SharedPort(Arc::clone(&port))),
            test_executable_digest,
            isolated_recovery_host,
        )?;
        let evaluator = Path::new(crate::selector::SANDBOX_SELECTOR_SOCKET);
        let administrator = Path::new(crate::selector::installation::SANDBOX_ADMIN_SOCKET);
        let recovery_record = Path::new(crate::selector::installation::SANDBOX_ARTIFACT_ROOT)
            .join("installation-update.cbor");
        assert!(matches!(runtime.mode, SelectorMode::RecoveryPending(_)));
        assert!(!evaluator.exists());
        assert!(recovery_record.exists());
        let runtime = std::thread::spawn(move || runtime.serve());

        let mut connection = UnixStream::connect(administrator)?;
        connection.set_read_timeout(Some(CLIENT_IO_TIMEOUT))?;
        let challenge = crate::evaluator_protocol::decode_canonical(&read_frame(&mut connection)?)?;
        let challenge = crate::evaluator_protocol::array(&challenge, 5)?;
        assert_eq!(crate::evaluator_protocol::uint(&challenge[4])?, 1);
        write_frame(&mut connection, &pending_update)?;
        connection.shutdown(std::net::Shutdown::Write)?;
        let acknowledgement = read_frame(&mut connection)?;
        // SIR1 is gone before the RCA1 is sent.
        assert!(!recovery_record.exists());
        assert!(!acknowledgement.is_empty());
        let mut rest = Vec::new();
        connection.read_to_end(&mut rest)?;
        assert!(rest.is_empty());

        let opened = std::time::Instant::now();
        while !evaluator.exists() && opened.elapsed() < CLIENT_IO_TIMEOUT {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(evaluator.exists());
        fs::remove_file(administrator)?;
        assert!(runtime
            .join()
            .map_err(|_| "root selector runtime panicked")?
            .is_err());
        port.finish()?;
        assert!(!evaluator.exists());
        Ok(())
    }

    /// `/proc/<pid>/stat` as the overdue test reads it: absent. The only
    /// recorded PID is this process's, whose runtime threads the port joined
    /// when it terminated that runtime. The production reader is exercised
    /// by the recovery tests' live and recycled PID cases.
    #[cfg(target_os = "linux")]
    fn isolated_process_stat(_pid: u64) -> std::io::Result<String> {
        Err(std::io::ErrorKind::NotFound.into())
    }

    /// [`isolated_recovery_host`] for a SIR1 that a live update of this
    /// process's runtime committed.
    #[cfg(target_os = "linux")]
    fn overdue_recovery_host(
        directory: Arc<File>,
        executable_digest: runtime_start::ExecutableDigest,
    ) -> RecoveryHost {
        isolated_recovery_host(directory, executable_digest)
            .with_process_stat(isolated_process_stat)
    }

    /// A runtime that answers the installed state's `describe` and hands its
    /// control listener to the test.
    #[cfg(target_os = "linux")]
    fn described_runtime(
        started: std::sync::mpsc::Sender<UnixListener>,
    ) -> TestResult<RuntimeStart> {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        Ok(Box::new(move || {
            let execute_listener = bind_provider_endpoint("/run/pigloros/provider-execute.sock")?;
            let control_listener = bind_provider_endpoint("/run/pigloros/provider-control.sock")?;
            started
                .send(control_listener)
                .map_err(|_| "runtime start channel closed")?;
            Ok(vec![std::thread::spawn(move || {
                serve_installed_describe_response(&execute_listener, &fixture)
                    .map_err(|error| error.to_string())
            })])
        }))
    }

    /// The provider side of a live update that never answers: it reads RCC1,
    /// RCU1 and the selector's write EOF, then holds the connection until the
    /// selector hangs up at its deadline.
    #[cfg(target_os = "linux")]
    fn stall_control_exchange(listener: &UnixListener) -> TestResult {
        use rustix::event::{poll, PollFd, PollFlags, Timespec};

        let mut stream = accept_test_connection(listener)?;
        stream.set_read_timeout(Some(INITIAL_IO_TIMEOUT))?;
        read_frame(&mut stream)?;
        read_frame(&mut stream)?;
        let mut trailing = Vec::new();
        stream.read_to_end(&mut trailing)?;
        if !trailing.is_empty() {
            return Err("revocation update contained trailing bytes".into());
        }
        let bound = Timespec {
            tv_sec: i64::try_from(CLIENT_IO_TIMEOUT.as_secs())?,
            tv_nsec: 0,
        };
        let mut hangup = [PollFd::new(&stream, PollFlags::empty())];
        poll(&mut hangup, Some(&bound))?;
        if hangup[0].revents().contains(PollFlags::HUP) {
            Ok(())
        } else {
            Err("the selector kept the control connection open".into())
        }
    }

    /// ADR-069 R12 §8 and I14: a live update that times out after its SIR1
    /// commit in a running selector is overdue. Admission stays closed, the
    /// selector removes its own evaluator leaf, runs exactly one recovery
    /// operation, and opens normally from the next SIC1 only after durable
    /// completion. The administrative listener stays bound throughout, and
    /// the administrator receives no reply.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_overdue_live_update_recovers_before_a_normal_open() -> TestResult {
        if matches!(
            isolated_role(
                "root_selector::tests::an_overdue_live_update_recovers_before_a_normal_open"
            )?,
            IsolatedCompositionRole::Delegated
        ) {
            return Ok(());
        }

        let _paths = FixedCompositionFixture::create()?;
        let root = Path::new(crate::selector::installation::SANDBOX_ARTIFACT_ROOT);
        drop(crate::selector::installation::tests::materialize_root_selector_state(root)?);
        let update_fixture =
            crate::selector::installation::tests::updates::UpdateFixture::at(root)?;
        fs::create_dir_all(ISOLATED_CGROUPS)?;
        let (started, started_runtime) = std::sync::mpsc::channel();
        let port = Arc::new(InProcessProviderPort {
            recovery: Some(
                crate::selector::recovery::tests::PeerPort::new(
                    &Path::new("/").join(SANDBOX_RECOVERY_DIRECTORY_RELATIVE),
                    crate::selector::recovery::tests::Script::default(),
                )
                .with_control_group(isolated_peer_cgroup),
            ),
            ..InProcessProviderPort::starting(vec![
                described_runtime(started)?,
                replacement_runtime()?,
            ])
        });
        let runtime = RootSelectorRuntime::activate_with(
            Arc::new(SharedPort(Arc::clone(&port))),
            test_executable_digest,
            overdue_recovery_host,
        )?;
        assert!(matches!(runtime.mode, SelectorMode::Admitting { .. }));
        let evaluator = Path::new(crate::selector::SANDBOX_SELECTOR_SOCKET);
        let administrator = Path::new(crate::selector::installation::SANDBOX_ADMIN_SOCKET);
        let recovery_record = root.join("installation-update.cbor");
        let first_evaluator = path_identity(evaluator)?;
        let bound_administrator = path_identity(administrator)?;
        let control_listener = started_runtime.recv()?;
        port.adopt(std::thread::spawn(move || {
            stall_control_exchange(&control_listener).map_err(|error| error.to_string())
        }))?;
        let runtime = std::thread::spawn(move || runtime.serve());

        let mut connection = UnixStream::connect(administrator)?;
        connection.set_read_timeout(Some(CLIENT_IO_TIMEOUT))?;
        let challenge = read_frame(&mut connection)?;
        write_frame(
            &mut connection,
            &update_fixture.request_from_challenge(&challenge, None)?,
        )?;
        connection.shutdown(std::net::Shutdown::Write)?;
        let mut reply = Vec::new();
        connection.read_to_end(&mut reply)?;
        assert!(reply.is_empty());

        // SIR1 is removed only after the old leaf is gone, and the normal
        // open binds a new one after that.
        let waited = std::time::Instant::now();
        while (recovery_record.exists() || !evaluator.exists())
            && waited.elapsed() < CLIENT_IO_TIMEOUT
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!recovery_record.exists());
        assert_ne!(path_identity(evaluator)?, first_evaluator);
        assert_eq!(path_identity(administrator)?, bound_administrator);
        let calls = port
            .recovery
            .as_ref()
            .map(crate::selector::recovery::tests::PeerPort::calls)
            .unwrap_or_default();
        assert_eq!(calls.len(), 4, "{calls:?}");

        fs::remove_file(administrator)?;
        assert!(runtime
            .join()
            .map_err(|_| "root selector runtime panicked")?
            .is_err());
        port.finish()?;
        assert!(!evaluator.exists());
        Ok(())
    }

    fn bind_provider_endpoint(path: &str) -> TestResult<UnixListener> {
        let listener = UnixListener::bind(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(SOCKET_MODE))?;
        Ok(listener)
    }

    /// The first runtime's provider thread answers activation's `describe`
    /// and two executions. Its control listener goes to the test, which
    /// serves the live update on it.
    fn initial_runtime(
        admitted: &AdmittedSelectorProvider,
        request: &crate::evaluator_protocol::EvaluationRequest,
        resolved: &crate::selector::installation::ResolvedInstalledCase,
        started: std::sync::mpsc::Sender<UnixListener>,
    ) -> TestResult<RuntimeStart> {
        let control_fixture =
            crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let execute_fixture =
            crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let requirement = request
            .sandbox_requirement
            .as_ref()
            .ok_or("sandbox requirement missing")?;
        let (image, launch) =
            selected_image_and_launch(admitted, requirement, FIXTURE_ADMISSION_TIME)?;
        let commitment = admitted.provider().derive_selector_grant_commitment(
            &image.image,
            &launch,
            request,
            resolved.attempt(),
            &[],
        )?;
        let current_epochs = [
            admitted.bootstrap().trust().trust_epoch(),
            admitted.bootstrap().revocation().revocation_epoch(),
            admitted.bootstrap().policy().policy_epoch(),
        ];
        let execute_provider_identity = admitted.provider().clone();
        Ok(Box::new(move || {
            let execute_listener = bind_provider_endpoint("/run/pigloros/provider-execute.sock")?;
            let control_listener = bind_provider_endpoint("/run/pigloros/provider-control.sock")?;
            let execute_provider = std::thread::spawn(move || {
                serve_describe_response(
                    &execute_listener,
                    &control_fixture,
                    &execute_provider_identity,
                )
                .map_err(|error| error.to_string())?;
                serve_execution_responses(
                    &execute_listener,
                    &execute_fixture,
                    &execute_provider_identity,
                    &commitment,
                    &[(current_epochs, false), (current_epochs, true)],
                )
                .map_err(|error| error.to_string())
            });
            started
                .send(control_listener)
                .map_err(|_| "runtime start channel closed")?;
            Ok(vec![execute_provider])
        }))
    }

    /// R11 §8.6: after the live update the fenced runtime is never described
    /// again. The port stops it (joining its threads, which leaves both leaves
    /// refusing), the selector removes the leaves, and this fresh runtime
    /// under a new slot answers the successor's `describe`.
    fn replacement_runtime() -> TestResult<RuntimeStart> {
        let successor_fixture =
            crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        Ok(Box::new(move || {
            let execute_listener = bind_provider_endpoint("/run/pigloros/provider-execute.sock")?;
            let control_listener = bind_provider_endpoint("/run/pigloros/provider-control.sock")?;
            Ok(vec![std::thread::spawn(move || {
                let _control = control_listener;
                serve_installed_describe_response(&execute_listener, &successor_fixture)
                    .map_err(|error| error.to_string())
            })])
        }))
    }

    /// Installs the fixed composition with sanitizer-proof provider headroom.
    ///
    /// The runtime bounds each provider round trip by the selected case watchdog.
    /// Under `ASan` and a loaded CI runner the 1 s default corpus watchdog can
    /// expire before the provider stub answers, so this fixture selects a case
    /// whose watchdog matches the selector's initial I/O bound. Every authority,
    /// commitment, and identity check still runs on the exact installed bytes.
    fn installed_composition_fixture() -> TestResult<(
        crate::evaluator_protocol::EvaluationRequest,
        AdmittedSelectorProvider,
        crate::selector::installation::ResolvedInstalledCase,
    )> {
        let corpus = crate::selector_test_support::air_gapped_corpus_with_watchdog_ms(
            COMPOSITION_WATCHDOG_MS,
        )?;
        let (request, _, resolved) =
            crate::selector::installation::tests::root_selector_fixture_from_corpus(
                crate::selector::installation::tests::admitted_state()?,
                &corpus,
            )?;
        let admitted = crate::selector::installation::tests::materialize_root_selector_state_from(
            Path::new(crate::selector::installation::SANDBOX_ARTIFACT_ROOT),
            &corpus,
        )?;
        Ok((request, admitted, resolved))
    }

    /// Reports every failure, so an early update error is not hidden behind
    /// the provider stub timeouts it causes.
    fn all_succeeded(results: [TestResult; 2]) -> TestResult {
        let errors: Vec<_> = results.into_iter().filter_map(Result::err).collect();
        if errors.is_empty() {
            Ok(())
        } else {
            let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
            Err(messages.join("; ").into())
        }
    }

    fn evaluate_fixed_runtime_request(
        request: &crate::evaluator_protocol::EvaluationRequest,
        attempt: &crate::evaluator::CaseAttempt,
    ) -> TestResult<crate::selector_protocol::DecodedSelectorReply> {
        let encoded = encoded_request(request, attempt)?;
        let mut client = UnixStream::connect(crate::selector::SANDBOX_SELECTOR_SOCKET)?;
        client.set_read_timeout(Some(CLIENT_IO_TIMEOUT))?;
        write_frame(&mut client, &encoded.control)?;
        client.write_all(&encoded.attempt_stream)?;
        client.shutdown(std::net::Shutdown::Write)?;
        let control = read_frame(&mut client)?;
        let mut trailing = Vec::new();
        client.read_to_end(&mut trailing)?;
        Ok(crate::selector_protocol::decode_reply(
            &control,
            &trailing,
            &encoded,
            request.request_digest,
            SELECTOR_INPUT_LIMIT,
        )?)
    }

    #[test]
    fn closed_helpers_cover_error_mapping_randomness_and_input_bounds() {
        assert_eq!(artifact_invalid(()), SelectorBoundaryError::ArtifactInvalid);
        assert_eq!(
            selector_unavailable(()),
            SelectorBoundaryError::SelectorUnavailable
        );
        assert_eq!(io_error(()), SelectorBoundaryError::Io);
        map_to_unit_error(());
        assert_eq!(checked_staged_input_length(0, 0), Ok(0));
        assert_eq!(framed_control_length(1), Ok(1));
        assert_eq!(
            framed_control_length(usize::MAX),
            Err(SelectorBoundaryError::ArtifactInvalid)
        );
        assert_eq!(checked_staged_input_length(u64::MAX, 1), Err(()));
        assert_eq!(
            checked_staged_input_length(SELECTOR_INPUT_LIMIT, 1),
            Err(())
        );

        let bindings = EvaluationNamespaceBindings::default();
        assert_eq!(
            bindings.release(
                EvaluationNamespaceLease {
                    namespace: [0; 14],
                    request_digest: [0; 32],
                    conflict: true,
                },
                false,
            ),
            Ok(())
        );
        assert_eq!(
            bindings.release(
                EvaluationNamespaceLease {
                    namespace: [0; 14],
                    request_digest: [0; 32],
                    conflict: false,
                },
                false,
            ),
            Err(SelectorBoundaryError::SelectorUnavailable)
        );
    }

    #[test]
    fn administrative_framing_requires_one_bounded_frame_and_eof() -> TestResult {
        let mut framed = Vec::new();
        write_control_frame(&mut framed, b"update")?;
        let mut input = std::io::Cursor::new(framed);
        assert_eq!(read_control_frame(&mut input)?, b"update");
        require_stream_eof(&mut input)?;

        assert!(write_control_frame(&mut Vec::new(), &[]).is_err());
        for length in [0, CONTROL_LIMIT + 1] {
            assert!(read_control_frame(&mut std::io::Cursor::new(length.to_be_bytes())).is_err());
        }
        assert!(read_control_frame(&mut std::io::Cursor::new([0, 0, 0, 1])).is_err());
        assert!(read_control_frame(&mut FailingReader).is_err());
        let mut truncated = std::io::Cursor::new(1_u32.to_be_bytes()).chain(FailingReader);
        assert!(read_control_frame(&mut truncated).is_err());
        assert!(require_stream_eof(&mut std::io::Cursor::new([1])).is_err());
        assert!(require_stream_eof(&mut FailingReader).is_err());
        assert!(write_control_frame(&mut FailingWriter, b"update").is_err());
        assert!(write_control_frame(
            &mut NthFailWriter {
                writes: 0,
                fail_at: 2,
            },
            b"update",
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn live_update_preparation_commits_only_a_challenge_bound_successor() -> TestResult {
        let fixture = crate::selector::installation::tests::updates::UpdateFixture::new()?;
        let admitted = fixture.admitted()?;
        let challenge = admitted.bootstrap().issue_update_challenge()?;
        let request = fixture.request(&challenge, None)?;
        let runtime = ProviderRuntimeSlot::allocate(&admitted)?.bind_observed_process(100, 200)?;
        let admission = SelectorAdmission::new(admitted, runtime);
        let closed = admission.close_and_snapshot()?;
        let recovery_directory = test_recovery_directory()?;
        let committed = prepare_live_update(
            &closed,
            &recovery_directory,
            fs::metadata(".")?.uid(),
            challenge,
            &request,
        )?;
        assert_ne!(committed.sir1_digest(), [0; 32]);
        assert!(committed.verify_recovery_floor().is_ok());
        assert!(admission.current().is_err());
        Ok(())
    }

    #[test]
    fn selector_admission_closes_with_one_sorted_live_attempt_snapshot() -> TestResult {
        let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let admission = SelectorAdmission::for_test(admitted)?;
        let second = admission.acquire([2; 16])?;
        let first = admission.acquire([1; 16])?;
        let duplicate = admission.acquire([2; 16])?;
        first.retain_provider_state()?;
        drop(first);
        let closed = admission.close_and_snapshot()?;
        assert_eq!(closed.live_attempt_ids, vec![[1; 16]]);
        assert!(admission.current().is_err());
        assert!(admission.acquire([3; 16]).is_err());
        assert!(second.begin_provider_execution().is_err());
        assert!(admission.retain_provider_state([3; 16]).is_err());
        assert!(admission.close_and_snapshot().is_err());

        drop(second);
        drop(duplicate);
        admission.reopen_previous(&closed.admitted)?;
        assert!(Arc::ptr_eq(&admission.current()?, &closed.admitted));
        assert!(admission.acquire([0; 16]).is_err());
        Ok(())
    }

    #[test]
    fn selector_snapshot_waits_for_authorized_provider_entry() -> TestResult {
        let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let admission = Arc::new(SelectorAdmission::for_test(admitted)?);
        let lease = admission.acquire([1; 16])?;
        let provider_entry = lease
            .begin_provider_execution()
            .map_err(|_| SelectorBoundaryError::SelectorUnavailable)?;
        let (closed_tx, closed_rx) = std::sync::mpsc::channel();

        thread::scope(|scope| -> TestResult {
            let closing = Arc::clone(&admission);
            scope.spawn(move || {
                drop(closed_tx.send(closing.close_and_snapshot()));
            });
            loop {
                let state = admission.state.lock().map_err(selector_unavailable)?;
                if !state.open {
                    break;
                }
                drop(state);
                thread::yield_now();
            }
            assert!(closed_rx.try_recv().is_err());
            drop(provider_entry);
            let closed = closed_rx.recv_timeout(Duration::from_secs(1))??;
            assert_eq!(closed.live_attempt_ids, vec![[1; 16]]);
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn transport_retry_cannot_cross_a_closed_selector_snapshot() -> TestResult {
        assert_transport_generation_fence(false)
    }

    #[test]
    fn transport_cannot_reuse_a_successor_attempt_from_a_stale_lease() -> TestResult {
        assert_transport_generation_fence(true)
    }

    #[test]
    fn transport_rechecks_held_image_and_executable_before_first_entry() -> TestResult {
        for kind in [
            InstallationObjectKind::ROOT_IMAGE,
            InstallationObjectKind::SUBJECT_EXECUTABLE,
        ] {
            assert_transport_image_recheck(kind, false)?;
        }
        Ok(())
    }

    #[test]
    fn transport_rechecks_held_image_and_executable_before_retry() -> TestResult {
        for kind in [
            InstallationObjectKind::ROOT_IMAGE,
            InstallationObjectKind::SUBJECT_EXECUTABLE,
        ] {
            assert_transport_image_recheck(kind, true)?;
        }
        Ok(())
    }

    fn assert_transport_image_recheck(
        kind: InstallationObjectKind,
        mutate_before_retry: bool,
    ) -> TestResult {
        use std::os::unix::fs::FileExt as _;

        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("provider.sock");
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(SOCKET_MODE))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        let (request, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let admission = SelectorAdmission::for_test(admitted)?;
        let lease = admission.acquire([1; 16])?;
        let requirement = request
            .sandbox_requirement
            .as_ref()
            .ok_or("requirement missing")?;
        let in_flight = InFlightAttempt::default();
        let mut request_admission = test_request_admission(&lease, requirement, &in_flight)?;
        let manifest = request_admission.selected_image.image.manifest();
        let identity = if kind == InstallationObjectKind::ROOT_IMAGE {
            manifest.root_image_blake3_digest
        } else {
            manifest.executable_blake3_digest
        };
        let held = lease
            .admitted
            .bootstrap()
            .installed()
            .artifact(kind, identity)?
            .file();
        // The test installation retains writable temporary files solely for
        // corruption injection; production installation descriptors are read-only.
        let execute = |request_admission: &mut SelectorProviderRequestAdmission<'_>| {
            transport.execute_staged(
                &fixture.provider,
                &fixture.commitment,
                &fixture.evaluation,
                &fixture.spx1,
                &mut std::io::Cursor::new(b"input"),
                Duration::from_secs(1),
                request_admission,
            )
        };
        if mutate_before_retry {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let (result_tx, result_rx) = std::sync::mpsc::channel();
            thread::scope(|scope| -> TestResult {
                let listener = &listener;
                let provider = scope.spawn(move || {
                    (|| -> TestResult {
                        let (mut stream, _) = listener.accept()?;
                        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
                        let _evaluation = read_frame(&mut stream)?;
                        let _spx1 = read_frame(&mut stream)?;
                        entered_tx.send(())?;
                        release_rx.recv_timeout(Duration::from_secs(1))?;
                        Ok(())
                    })()
                    .map_err(|error| error.to_string())
                });
                scope.spawn(|| {
                    let result = execute(&mut request_admission).map(|_| ());
                    assert!(result_tx.send(result).is_ok());
                });
                entered_rx.recv_timeout(Duration::from_secs(1))?;
                held.write_all_at(&[0xba], 0)?;
                release_tx.send(())?;
                assert!(matches!(
                    result_rx.recv_timeout(Duration::from_secs(1))?,
                    Err(ProviderTransportError::BeforeAdmission)
                ));
                provider.join().map_err(|_| "provider thread panicked")??;
                Ok(())
            })?;
        } else {
            held.write_all_at(&[0xba], 0)?;
            assert!(matches!(
                execute(&mut request_admission),
                Err(ProviderTransportError::BeforeAdmission)
            ));
        }
        assert!(request_admission.entry_proof.is_none());
        listener.set_nonblocking(true)?;
        assert!(matches!(
            listener.accept(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
        // A failed recheck reserves no entry and cannot stall live-update closure.
        let closed = admission.close_and_snapshot()?;
        // Only the retry case has already entered a provider-owned attempt.
        let expected: Vec<_> = mutate_before_retry.then_some([1; 16]).into_iter().collect();
        assert_eq!(closed.live_attempt_ids, expected);
        Ok(())
    }

    #[test]
    fn transport_rechecks_host_time_before_connecting() -> TestResult {
        let clocks: [fn() -> SystemTime; 2] = [
            || UNIX_EPOCH - Duration::from_secs(1),
            || UNIX_EPOCH + Duration::from_secs(2_200_000_000),
        ];
        for clock in clocks {
            let fixture =
                crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("provider.sock");
            let listener = UnixListener::bind(&path)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(SOCKET_MODE))?;
            let transport = ProviderTransport::from_path_for_test(&path)?;
            let (request, admitted, _) =
                crate::selector::installation::tests::root_selector_fixture()?;
            let admission = SelectorAdmission::for_test(admitted)?;
            let lease = admission.acquire([1; 16])?;
            let requirement = request
                .sandbox_requirement
                .as_ref()
                .ok_or("requirement missing")?;
            let in_flight = InFlightAttempt::default();
            let mut request_admission = test_request_admission(&lease, requirement, &in_flight)?;
            request_admission.admission_time = clock;
            assert!(matches!(
                transport.execute_staged(
                    &fixture.provider,
                    &fixture.commitment,
                    &fixture.evaluation,
                    &fixture.spx1,
                    &mut std::io::Cursor::new(b"input"),
                    Duration::from_secs(1),
                    &mut request_admission,
                ),
                Err(ProviderTransportError::BeforeAdmission)
            ));
            listener.set_nonblocking(true)?;
            assert!(matches!(
                listener.accept(),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));
            assert!(request_admission.entry_proof.is_none());
        }
        Ok(())
    }

    fn generation_fence_provider(
        listener: &UnixListener,
        entered: &std::sync::mpsc::Sender<()>,
        release: &std::sync::mpsc::Receiver<()>,
    ) -> Result<(), String> {
        (|| -> TestResult {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(1)))?;
            let _evaluation = read_frame(&mut stream)?;
            let _spx1 = read_frame(&mut stream)?;
            entered.send(())?;
            release.recv_timeout(Duration::from_secs(1))?;
            Ok(())
        })()
        .map_err(|error| error.to_string())
    }

    fn assert_transport_generation_fence(reopen_with_successor: bool) -> TestResult {
        let transport_fixture =
            crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("provider.sock");
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(SOCKET_MODE))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        let (request, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let admission = Arc::new(SelectorAdmission::for_test(admitted)?);
        let lease = admission.acquire([1; 16])?;
        let requirement = request
            .sandbox_requirement
            .as_ref()
            .ok_or("requirement missing")?;
        let in_flight = InFlightAttempt::default();
        let mut request_admission = test_request_admission(&lease, requirement, &in_flight)?;
        let (request_entered_tx, request_entered_rx) = std::sync::mpsc::channel();
        let (release_provider_tx, release_provider_rx) = std::sync::mpsc::channel();
        let (execution_tx, execution_rx) = std::sync::mpsc::channel();

        let successor_lease = thread::scope(|scope| -> TestResult<_> {
            // Keep the listener alive after the first connection closes so an
            // unauthorized retry cannot hide behind a connection failure.
            let listener = &listener;
            let provider = scope.spawn(move || {
                generation_fence_provider(listener, &request_entered_tx, &release_provider_rx)
            });
            scope.spawn(|| {
                let result = transport
                    .execute_staged(
                        &transport_fixture.provider,
                        &transport_fixture.commitment,
                        &transport_fixture.evaluation,
                        &transport_fixture.spx1,
                        &mut std::io::Cursor::new(b"input"),
                        Duration::from_secs(1),
                        &mut request_admission,
                    )
                    .map(|_| ());
                assert!(execution_tx.send(result).is_ok());
            });
            request_entered_rx.recv_timeout(Duration::from_secs(1))?;
            let (closed_tx, closed_rx) = std::sync::mpsc::channel();
            let closing = Arc::clone(&admission);
            scope.spawn(move || {
                drop(closed_tx.send(closing.close_and_snapshot()));
            });
            loop {
                let state = admission.state.lock().map_err(selector_unavailable)?;
                if !state.open {
                    break;
                }
                drop(state);
                thread::yield_now();
            }
            assert!(closed_rx.try_recv().is_err());
            release_provider_tx.send(())?;
            let closed = closed_rx.recv_timeout(Duration::from_secs(1))??;
            assert_eq!(closed.live_attempt_ids, vec![[1; 16]]);
            let successor_lease = if reopen_with_successor {
                reopen_with_fresh_runtime(&admission, &closed)?;
                Some(admission.acquire([1; 16])?)
            } else {
                None
            };
            assert!(matches!(
                execution_rx.recv_timeout(Duration::from_secs(1))?,
                Err(ProviderTransportError::BeforeAdmission)
            ));
            provider.join().map_err(|_| "provider thread panicked")??;
            Ok(successor_lease)
        })?;
        listener.set_nonblocking(true)?;
        assert!(matches!(
            listener.accept(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
        if let Some(current) = successor_lease {
            let mut stale_request = test_request_admission(&lease, requirement, &in_flight)?;
            assert!(matches!(
                transport.execute_staged(
                    &transport_fixture.provider,
                    &transport_fixture.commitment,
                    &transport_fixture.evaluation,
                    &transport_fixture.spx1,
                    &mut std::io::Cursor::new(b"input"),
                    Duration::from_secs(1),
                    &mut stale_request,
                ),
                Err(ProviderTransportError::BeforeAdmission)
            ));
            assert!(matches!(
                listener.accept(),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
            ));
            drop(stale_request);
            drop(lease);
            // A stale request's drop must not release the successor's slot.
            let mut current_request = test_request_admission(&current, requirement, &in_flight)?;
            assert!(current_request.begin().is_ok());
            current_request.entered();
        }
        Ok(())
    }

    #[test]
    fn pending_recovery_failure_never_reopens_previous_admission() -> TestResult {
        let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let admission = SelectorAdmission::for_test(admitted)?;
        let closed = admission.close_and_snapshot()?;
        let result = finish_failed_preparation(
            &admission,
            &closed,
            PrepareLiveUpdateError::RecoveryPending(SelectorBoundaryError::Io),
        );
        assert!(matches!(
            result,
            Err(InstallationUpdateError::Overdue(SelectorBoundaryError::Io))
        ));
        assert!(admission.current().is_err());
        Ok(())
    }

    /// A composition over `fixture`'s installation whose provider transport
    /// is `provider_path`, bound by this process, and whose recovery
    /// directory is `recovery`.
    fn update_composition(
        fixture: &crate::selector::installation::tests::updates::UpdateFixture,
        provider_path: &Path,
        recovery: &Path,
    ) -> TestResult<RootSelectorComposition> {
        let owner = fs::metadata(recovery)?.uid();
        Ok(RootSelectorComposition {
            service: RootSelectorService {
                admission_time: fixture_admission_time,
                admission: SelectorAdmission::for_test(fixture.admitted()?)?,
                transport: SelectedProviderTransport::new(ProviderTransport::from_path_for_test(
                    provider_path,
                )?),
                peer_uid: owner,
                evaluation_namespaces: EvaluationNamespaceBindings::default(),
                recovery_directory: Arc::new(File::open(recovery)?),
                recovery_owner: owner,
                diagnostics: recovery_pending::stderr_diagnostics(),
            },
            updates: Mutex::new(()),
            live_update_timeout: LIVE_UPDATE_TIMEOUT,
            lifecycle: Arc::new(InProcessProviderPort::refusing()),
            executable_digest: test_executable_digest,
        })
    }

    /// One administrative transaction on `composition`: the client reads the
    /// challenge and answers with `answer` applied to it, then write EOF.
    fn administer(
        composition: &RootSelectorComposition,
        answer: impl FnOnce(&[u8]) -> TestResult<Vec<u8>> + Send + 'static,
    ) -> TestResult<(Result<(), InstallationUpdateError>, Vec<u8>)> {
        let (mut client, mut server) = UnixStream::pair()?;
        let client = std::thread::spawn(move || -> Result<Vec<u8>, String> {
            let challenge = read_frame(&mut client).map_err(|error| error.to_string())?;
            let update = answer(&challenge).map_err(|error| error.to_string())?;
            write_frame(&mut client, &update).map_err(|error| error.to_string())?;
            client
                .shutdown(std::net::Shutdown::Write)
                .map_err(|error| error.to_string())?;
            let mut reply = Vec::new();
            let _read = client.read_to_end(&mut reply);
            Ok(reply)
        });
        let result = composition.process_installation_update(&mut server);
        drop(server);
        let reply = client.join().map_err(|_| "client thread panicked")??;
        Ok((result, reply))
    }

    /// ADR-069 R12 §8: a live update that fails after its SIR1 commit is
    /// overdue. Here the provider never answers the control exchange, so the
    /// 100 ms bound passes: SIR1 stays, admission stays closed and the
    /// administrator receives nothing. A failure before the commit is only
    /// refused and reopens previous-state admission.
    #[test]
    fn a_live_update_that_fails_after_its_sir1_commit_is_overdue() -> TestResult {
        use crate::selector::installation::tests::updates::UpdateFixture;

        let provider_directory = tempfile::tempdir()?;
        let provider_path = provider_directory.path().join("provider.sock");
        // It never accepts: the selector connects, sends RCC1 and RCU1, and
        // waits for an RCA1 until its deadline.
        let _provider_listener = UnixListener::bind(&provider_path)?;
        fs::set_permissions(&provider_path, fs::Permissions::from_mode(SOCKET_MODE))?;
        let recovery = tempfile::tempdir()?;
        fs::set_permissions(recovery.path(), fs::Permissions::from_mode(0o700))?;
        let fixture = Arc::new(UpdateFixture::new()?);
        let mut composition = update_composition(&fixture, &provider_path, recovery.path())?;
        let recovery_record = fixture.path().join("installation-update.cbor");

        // A peer other than the service's is refused before any challenge.
        let owner = composition.service.peer_uid;
        composition.service.peer_uid = owner.wrapping_add(1);
        let (_client, server) = UnixStream::pair()?;
        assert_eq!(
            composition.update_installation(server),
            Err(InstallationUpdateError::Refused(
                SelectorBoundaryError::ArtifactInvalid
            ))
        );
        composition.service.peer_uid = owner;

        // Before the commit: an SIU1 for another challenge is refused.
        let stale = Arc::clone(&fixture);
        let (result, reply) = administer(&composition, move |challenge| {
            stale.request_from_challenge(challenge, Some([9; 16]))
        })?;
        assert_eq!(
            result,
            Err(InstallationUpdateError::Refused(
                SelectorBoundaryError::ArtifactInvalid
            ))
        );
        assert!(reply.is_empty());
        assert!(!recovery_record.exists());
        assert!(composition.service.admission.current().is_ok());

        let exact = Arc::clone(&fixture);
        let (result, reply) = administer(&composition, move |challenge| {
            exact.request_from_challenge(challenge, None)
        })?;
        assert_eq!(
            result,
            Err(InstallationUpdateError::Overdue(
                SelectorBoundaryError::SelectorUnavailable
            ))
        );
        assert!(reply.is_empty());
        assert!(recovery_record.exists());
        assert!(composition.service.admission.current().is_err());
        Ok(())
    }

    /// A provider endpoint bound by this process with the socket mode the
    /// selector requires.
    fn provider_endpoint(directory: &Path) -> TestResult<(PathBuf, UnixListener)> {
        let path = directory.join("provider.sock");
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(SOCKET_MODE))?;
        Ok((path, listener))
    }

    /// A completed live update whose acknowledgement `deliver`s or not, on
    /// a fresh installation whose provider answers the control exchange.
    fn completed_update(
        prepare: impl FnOnce(&RootSelectorComposition),
        deliver: bool,
    ) -> TestResult<(Result<(), InstallationUpdateError>, bool)> {
        use crate::selector::installation::tests::updates::UpdateFixture;

        let provider_directory = tempfile::tempdir()?;
        let (provider_path, provider_listener) = provider_endpoint(provider_directory.path())?;
        let recovery = tempfile::tempdir()?;
        fs::set_permissions(recovery.path(), fs::Permissions::from_mode(0o700))?;
        let fixture = Arc::new(UpdateFixture::new()?);
        let mut composition = update_composition(&fixture, &provider_path, recovery.path())?;
        composition.live_update_timeout = INITIAL_IO_TIMEOUT;
        prepare(&composition);
        // The provider answers only once the administrator has sent its
        // update and, unless it waits for the reply, hung up.
        let (sent, administrator_done) = std::sync::mpsc::channel();
        let provider = std::thread::spawn(move || {
            administrator_done
                .recv()
                .map_err(|_| "the administrator never finished".to_owned())?;
            serve_control_response(&provider_listener).map_err(|error| error.to_string())
        });
        let (mut client, mut server) = UnixStream::pair()?;
        let exact = Arc::clone(&fixture);
        let client = std::thread::spawn(move || -> Result<(), String> {
            let challenge = read_frame(&mut client).map_err(|error| error.to_string())?;
            let update = exact
                .request_from_challenge(&challenge, None)
                .map_err(|error| error.to_string())?;
            write_frame(&mut client, &update).map_err(|error| error.to_string())?;
            client
                .shutdown(std::net::Shutdown::Write)
                .map_err(|error| error.to_string())?;
            let reply = deliver.then_some(client);
            sent.send(())
                .map_err(|_| "the provider is gone".to_owned())?;
            if let Some(mut client) = reply {
                let mut received = Vec::new();
                let _read = client.read_to_end(&mut received);
            }
            Ok(())
        });
        let result = composition.process_installation_update(&mut server);
        drop(server);
        client.join().map_err(|_| "client thread panicked")??;
        provider.join().map_err(|_| "provider thread panicked")??;
        Ok((
            result,
            fixture.path().join("installation-update.cbor").exists(),
        ))
    }

    /// After the durable completion, a failure to retire the previous
    /// generation leaves no successor admitted, so the update is overdue
    /// (crash row 8); losing only the acknowledgement is refused.
    #[test]
    fn steps_after_completion_are_overdue_until_only_the_reply_is_lost() -> TestResult {
        let (result, sir1) = completed_update(
            |composition| {
                let states = &composition.service.evaluation_namespaces.states;
                let _poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _guard = states
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    std::panic::resume_unwind(Box::new(()));
                }));
            },
            true,
        )?;
        assert_eq!(
            result,
            Err(InstallationUpdateError::Overdue(
                SelectorBoundaryError::SelectorUnavailable
            ))
        );
        assert!(!sir1);

        let (result, sir1) = completed_update(|_| {}, false)?;
        assert_eq!(
            result,
            Err(InstallationUpdateError::Refused(SelectorBoundaryError::Io))
        );
        assert!(!sir1);
        Ok(())
    }

    /// The administrative loop keeps serving after a refused transaction and
    /// returns `Ok` as soon as one is overdue, before it is stopped.
    #[test]
    fn administration_returns_at_the_first_overdue_update() -> TestResult {
        use crate::selector::installation::tests::updates::UpdateFixture;

        let provider_directory = tempfile::tempdir()?;
        // It never accepts, so the committed update is overdue.
        let (provider_path, _provider_listener) = provider_endpoint(provider_directory.path())?;
        let recovery = tempfile::tempdir()?;
        fs::set_permissions(recovery.path(), fs::Permissions::from_mode(0o700))?;
        let fixture = UpdateFixture::new()?;
        let composition = update_composition(&fixture, &provider_path, recovery.path())?;
        let directory = ListenerTestDirectory::create()?;
        let listener = OwnedAdministratorListener {
            inner: OwnedSelectorListener::bind_path(&directory.socket, directory.uid)?,
        };
        listener.set_nonblocking()?;
        // No connection waits yet: one poll sleeps and keeps serving.
        assert!(administer_once(&listener, &composition)?.is_continue());
        let running = AtomicBool::new(false);
        let transaction = |nonce: Option<[u8; 16]>| -> TestResult<Vec<u8>> {
            let mut client = UnixStream::connect(&directory.socket)?;
            client.set_read_timeout(Some(INITIAL_IO_TIMEOUT))?;
            let challenge = read_frame(&mut client)?;
            write_frame(
                &mut client,
                &fixture.request_from_challenge(&challenge, nonce)?,
            )?;
            client.shutdown(std::net::Shutdown::Write)?;
            let mut reply = Vec::new();
            client.read_to_end(&mut reply)?;
            Ok(reply)
        };
        let served = thread::scope(|scope| -> TestResult<Result<(), SelectorBoundaryError>> {
            let serving = scope.spawn(|| serve_administrator(&listener, &composition, &running));
            assert!(transaction(Some([9; 16]))?.is_empty());
            assert!(transaction(None)?.is_empty());
            // A loop that kept serving would now lose its pathname and fail.
            fs::remove_file(&directory.socket)?;
            serving.join().map_err(|_| "administration panicked".into())
        })?;
        assert_eq!(served, Ok(()));
        assert!(fixture.path().join("installation-update.cbor").exists());
        Ok(())
    }

    #[test]
    fn commit_phase_mapping_and_impossible_entry_state_fail_closed() -> TestResult {
        assert!(matches!(
            PrepareLiveUpdateError::from(InstallationUpdateCommitError::BeforeRecovery(
                SelectorBoundaryError::ArtifactInvalid,
            )),
            PrepareLiveUpdateError::BeforeRecovery(SelectorBoundaryError::ArtifactInvalid)
        ));
        assert!(matches!(
            PrepareLiveUpdateError::from(InstallationUpdateCommitError::RecoveryPending(
                SelectorBoundaryError::Io,
            )),
            PrepareLiveUpdateError::RecoveryPending(SelectorBoundaryError::Io)
        ));

        let (request, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let admission = SelectorAdmission::for_test(admitted)?;
        assert!(admission
            .begin_provider_execution([1; 16], &admission.current()?)
            .is_err());
        admission.finish_provider_entry([1; 16], false);
        let lease = admission.acquire([1; 16])?;
        let requirement = request
            .sandbox_requirement
            .as_ref()
            .ok_or("requirement missing")?;
        let in_flight = InFlightAttempt::default();
        let mut provider_requests = test_request_admission(&lease, requirement, &in_flight)?;
        assert!(provider_requests.begin().is_ok());
        assert!(provider_requests.entry_proof.is_some());
        assert!(provider_requests.begin().is_err());
        provider_requests.entered();
        assert!(provider_requests.entry_proof.is_none());
        provider_requests.entered();
        assert!(provider_requests.begin().is_ok());
        drop(provider_requests);
        let closed = admission.close_and_snapshot()?;
        assert_eq!(closed.live_attempt_ids, vec![[1; 16]]);
        Ok(())
    }

    #[test]
    fn selector_admission_reopens_only_with_the_exact_successor_transition() -> TestResult {
        let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let admission = SelectorAdmission::for_test(admitted)?;
        let current = admission.current()?;
        let (_, premature, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let runtime = successor_runtime(&premature)?;
        assert!(admission
            .admit_successor(&current, premature, runtime, &[])
            .is_err());
        let closed = admission.close_and_snapshot()?;
        let (_, foreign, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let foreign = Arc::new(foreign);
        assert!(admission.reopen_previous(&foreign).is_err());
        let (_, successor, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let runtime = successor_runtime(&successor)?;
        assert!(admission
            .admit_successor(&foreign, successor, runtime, &[])
            .is_err());
        let (_, successor, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let runtime = successor_runtime(&successor)?;
        admission.admit_successor(&closed.admitted, successor, runtime.clone(), &[])?;
        assert_eq!(
            admission
                .state
                .lock()
                .map_err(|_| "admission lock poisoned")?
                .runtime,
            runtime
        );
        assert!(!Arc::ptr_eq(&admission.current()?, &closed.admitted));
        assert!(admission.reopen_previous(&closed.admitted).is_err());
        Ok(())
    }

    fn reopen_with_fresh_runtime(
        admission: &SelectorAdmission,
        closed: &ClosedSelectorAdmission,
    ) -> TestResult {
        let (_, successor, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let runtime = successor_runtime(&successor)?;
        admission.admit_successor(
            &closed.admitted,
            successor,
            runtime,
            &closed.live_attempt_ids,
        )?;
        Ok(())
    }

    fn successor_runtime(
        successor: &AdmittedSelectorProvider,
    ) -> TestResult<AdmittedProviderRuntime> {
        Ok(ProviderRuntimeSlot::allocate(successor)?.bind_observed_process(2, 3)?)
    }

    /// ADR-069 R11 §8.6 m10: a provider-owned attempt of the fenced runtime
    /// leaves the table only when the RCA1-echoed cancelled set names it.
    #[test]
    fn the_successor_drops_exactly_the_cancelled_provider_attempts() -> TestResult {
        let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let admission = SelectorAdmission::for_test(admitted)?;
        let owned = admission.acquire([1; 16])?;
        admission.retain_provider_state([1; 16])?;
        let pending = admission.acquire([2; 16])?;
        let closed = admission.close_and_snapshot()?;
        assert_eq!(closed.live_attempt_ids, vec![[1; 16]]);

        let (_, successor, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let runtime = successor_runtime(&successor)?;
        assert_eq!(
            admission.admit_successor(&closed.admitted, successor, runtime, &[[2; 16]]),
            Err(SelectorBoundaryError::ArtifactInvalid)
        );
        assert!(admission.current().is_err());

        let (_, successor, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let runtime = successor_runtime(&successor)?;
        admission.admit_successor(
            &closed.admitted,
            successor,
            runtime,
            &closed.live_attempt_ids,
        )?;
        assert!(admission
            .state
            .lock()
            .map_err(|_| "admission lock poisoned")?
            .attempts
            .is_empty());
        drop((owned, pending));
        let current = admission.current()?;
        assert!(!Arc::ptr_eq(&current, &closed.admitted));
        drop(admission.acquire([1; 16])?);
        Ok(())
    }

    #[test]
    fn the_selected_transport_is_replaced_whole_and_fails_closed_when_poisoned() -> TestResult {
        let directory = tempfile::tempdir()?;
        let first = directory.path().join("first.sock");
        let second = directory.path().join("second.sock");
        let _first_listener = UnixListener::bind(&first)?;
        let _second_listener = UnixListener::bind(&second)?;
        let selected =
            SelectedProviderTransport::new(ProviderTransport::from_path_for_test(&first)?);
        let before = selected.current()?;
        selected.replace(ProviderTransport::from_path_for_test(&second)?)?;
        let after = selected.current()?;
        assert!(!Arc::ptr_eq(&before, &after));
        assert!(Arc::ptr_eq(&after, &selected.current()?));

        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = selected
                .0
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new(()));
        }))
        .is_err());
        assert_eq!(
            selected.current().err(),
            Some(SelectorBoundaryError::SelectorUnavailable)
        );
        assert_eq!(
            selected.replace(ProviderTransport::from_path_for_test(&first)?),
            Err(SelectorBoundaryError::SelectorUnavailable)
        );
        Ok(())
    }

    #[test]
    fn the_selected_transport_forwards_control_and_fails_closed_when_poisoned() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("provider.sock");
        let listener = UnixListener::bind(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(SOCKET_MODE))?;
        // A provider that reads each request and closes without answering; it
        // hands its listener back, still bound.
        let provider = thread::spawn(move || -> std::io::Result<UnixListener> {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept()?;
                stream.read_to_end(&mut Vec::new())?;
            }
            Ok(listener)
        });
        let selected =
            SelectedProviderTransport::new(ProviderTransport::from_path_for_test(&path)?);
        let (cancel, cancel_bytes) = fixture.provider.cancel_request(
            [5; 16],
            derived_nonce("selector tests"),
            [7; 16],
            [8; 32],
        )?;
        let (reconcile, reconcile_bytes) = fixture.provider.reconcile_request(
            [5; 16],
            derived_nonce("selector tests"),
            [7; 16],
            [8; 32],
        )?;
        let unreachable = Some(ProviderControlError::Boundary(
            SelectorBoundaryError::SelectorUnavailable,
        ));
        let timeout = Duration::from_secs(30);
        let forward = |selected: &SelectedProviderTransport| {
            (
                selected
                    .cancel(&fixture.provider, &cancel, &cancel_bytes, None, timeout)
                    .err(),
                selected
                    .reconcile(
                        &fixture.provider,
                        &reconcile,
                        &reconcile_bytes,
                        None,
                        timeout,
                    )
                    .err(),
            )
        };
        assert_eq!(
            forward(&selected),
            (unreachable.clone(), unreachable.clone())
        );
        let listener = provider.join().map_err(|_| "provider panicked")??;

        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = selected
                .0
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new(()));
        }))
        .is_err());
        assert_eq!(forward(&selected), (unreachable.clone(), unreachable));
        // The listener is alive, and the poisoned selector never connected.
        listener.set_nonblocking(true)?;
        assert_eq!(
            listener.accept().err().map(|error| error.kind()),
            Some(std::io::ErrorKind::WouldBlock)
        );
        Ok(())
    }

    #[test]
    fn selector_admission_retires_only_the_closed_current_provider() -> TestResult {
        let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let admission = SelectorAdmission::for_test(admitted)?;
        let current = admission.current()?;
        admission.release([9; 16], &current);

        let (_, foreign, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let foreign = Arc::new(foreign);
        assert!(admission
            .finish_provider_state([9; 16], &foreign, false)
            .is_ok());
        assert!(admission
            .finish_provider_state([9; 16], &current, false)
            .is_err());

        let lease = admission.acquire([1; 16])?;
        let closed = admission.close_and_snapshot()?;
        assert!(admission
            .finish_provider_state([9; 16], &closed.admitted, false)
            .is_ok());
        admission.finish_provider_state([1; 16], &closed.admitted, true)?;
        assert!(admission.retire_previous(&foreign).is_err());
        admission.retire_previous(&closed.admitted)?;
        assert!(admission.current().is_err());
        assert!(admission
            .state
            .lock()
            .map_err(|_| "admission lock poisoned")?
            .attempts
            .is_empty());
        drop(lease);
        Ok(())
    }

    /// How a replacement port misbehaves after the live update.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ReplacementFault {
        /// `terminate_stale_runtimes` refuses: nothing is started.
        StaleRefused,
        /// The started unit echoes another challenge.
        WrongChallenge,
        /// The started unit reports another lifecycle scope.
        WrongScope,
        /// The started runtime closes the `describe` connection unanswered.
        DescribeFails,
        /// The runtime answers `describe`, but a provider-owned attempt is
        /// missing from the RCA1 cancelled set, so admission refuses.
        AdmissionRejected,
    }

    /// When each stale termination was called, and the deadline it was given.
    type StaleCalls = Arc<Mutex<Vec<(std::time::Instant, std::time::Instant)>>>;

    /// The in-process port with one injected fault; records stale terminations.
    struct FaultyPort {
        inner: Arc<InProcessProviderPort>,
        fault: ReplacementFault,
        stale_calls: StaleCalls,
    }

    impl ProviderLifecyclePort for FaultyPort {
        fn terminate_stale_runtimes(
            &self,
            challenge: ObservationChallenge,
            deadline: std::time::Instant,
        ) -> Result<StaleUnitsObservation, ProviderLifecycleError> {
            self.stale_calls
                .lock()
                .map_err(|_| ProviderLifecycleError::Unavailable)?
                .push((std::time::Instant::now(), deadline));
            if self.fault == ReplacementFault::StaleRefused {
                return Err(ProviderLifecycleError::ResidualResource);
            }
            self.inner.terminate_stale_runtimes(challenge, deadline)
        }

        fn start_provider_runtime(
            &self,
            slot: &RuntimeSlotTarget<'_>,
            deadline: std::time::Instant,
        ) -> Result<StartedRuntimeObservation, ProviderLifecycleError> {
            let started = self.inner.start_provider_runtime(slot, deadline)?;
            let challenge = if self.fault == ReplacementFault::WrongChallenge {
                ObservationChallenge::for_test([9; 16])
            } else {
                started.challenge()
            };
            let scope = if self.fault == ReplacementFault::WrongScope {
                [9; 16]
            } else {
                started.lifecycle_scope_id()
            };
            Ok(StartedRuntimeObservation::new(
                challenge,
                scope,
                started.main_pid(),
                started.main_start_time_ticks(),
                started.control_group().clone(),
            ))
        }
        fn terminate_previous_runtime(
            &self,
            target: &PreviousRuntimeTarget<'_>,
            deadline: std::time::Instant,
        ) -> Result<PreviousRuntimeObservation, ProviderLifecycleError> {
            self.inner.terminate_previous_runtime(target, deadline)
        }

        fn reconcile_recovery_slot(
            &self,
            target: &RecoverySlotTarget<'_>,
            deadline: std::time::Instant,
        ) -> Result<RecoverySlotObservation, ProviderLifecycleError> {
            self.inner.reconcile_recovery_slot(target, deadline)
        }

        fn start_recovery_peer(
            &self,
            launch: &RecoveryPeerLaunch<'_>,
            deadline: std::time::Instant,
        ) -> Result<RecoveryPeerObservation, ProviderLifecycleError> {
            self.inner.start_recovery_peer(launch, deadline)
        }
    }

    fn replacement_start(fault: ReplacementFault) -> TestResult<RuntimeStart> {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        Ok(Box::new(move || {
            if matches!(
                fault,
                ReplacementFault::WrongChallenge | ReplacementFault::WrongScope
            ) {
                return Ok(Vec::new());
            }
            let execute = bind_provider_endpoint("/run/pigloros/provider-execute.sock")?;
            let control = bind_provider_endpoint("/run/pigloros/provider-control.sock")?;
            Ok(vec![std::thread::spawn(move || {
                let _control = control;
                if fault == ReplacementFault::DescribeFails {
                    drop(accept_test_connection(&execute).map_err(|error| error.to_string())?);
                    return Ok(());
                }
                serve_installed_describe_response(&execute, &fixture)
                    .map_err(|error| error.to_string())
            })])
        }))
    }

    /// R11 §8.6 failure paths under the fixed root installation: each one
    /// keeps admission closed, still acknowledges the durable update, and
    /// stops any runtime that was started but not admitted.
    #[cfg(target_os = "linux")]
    #[test]
    fn runtime_replacement_failures_keep_admission_closed() -> TestResult {
        if matches!(
            isolated_role(
                "root_selector::tests::runtime_replacement_failures_keep_admission_closed"
            )?,
            IsolatedCompositionRole::Delegated
        ) {
            return Ok(());
        }
        let _paths = FixedCompositionFixture::create()?;
        installed_composition_fixture()?;
        let provider_directory = tempfile::tempdir()?;
        let provider_path = provider_directory.path().join("provider.sock");
        let _provider_listener = UnixListener::bind(&provider_path)?;
        for (fault, stale_calls_expected) in [
            (ReplacementFault::StaleRefused, 1),
            (ReplacementFault::WrongChallenge, 2),
            (ReplacementFault::WrongScope, 2),
            (ReplacementFault::DescribeFails, 2),
            (ReplacementFault::AdmissionRejected, 2),
        ] {
            let inner = Arc::new(InProcessProviderPort::starting(vec![replacement_start(
                fault,
            )?]));
            let stale_calls = StaleCalls::default();
            let admitted = InstalledSelectorState::open()?
                .authenticate_bootstrap()?
                .admit_provider()?;
            let composition = RootSelectorComposition {
                service: RootSelectorService {
                    admission_time: fixture_admission_time,
                    admission: SelectorAdmission::for_test(admitted)?,
                    transport: SelectedProviderTransport::new(
                        ProviderTransport::from_path_for_test(&provider_path)?,
                    ),
                    peer_uid: ROOT_UID,
                    evaluation_namespaces: EvaluationNamespaceBindings::default(),
                    recovery_directory: test_recovery_directory()?,
                    recovery_owner: ROOT_UID,
                    diagnostics: recovery_pending::stderr_diagnostics(),
                },
                updates: Mutex::new(()),
                live_update_timeout: LIVE_UPDATE_TIMEOUT,
                lifecycle: Arc::new(FaultyPort {
                    inner: Arc::clone(&inner),
                    fault,
                    stale_calls: Arc::clone(&stale_calls),
                }),
                executable_digest: test_executable_digest,
            };
            let owned = composition.service.admission.acquire([1; 16])?;
            if fault == ReplacementFault::AdmissionRejected {
                composition
                    .service
                    .admission
                    .retain_provider_state([1; 16])?;
            }
            let before = composition.service.transport.current()?;
            let closed = composition.service.admission.close_and_snapshot()?;
            let successor = InstalledSelectorState::open()?.authenticate_bootstrap()?;
            let acknowledgement = composition.replace_runtime(SynchronizedInstallationUpdate {
                admission: closed,
                successor,
                acknowledgement: vec![7, 8],
                cancelled_attempt_ids: Vec::new(),
            })?;
            drop(owned);
            assert_eq!(acknowledgement, vec![7, 8], "{fault:?}");
            assert!(
                composition.service.admission.current().is_err(),
                "{fault:?}"
            );
            assert_eq!(
                Arc::ptr_eq(&before, &composition.service.transport.current()?),
                fault != ReplacementFault::AdmissionRejected,
                "{fault:?}"
            );
            let stale_calls = stale_calls.lock().map_err(|_| "poisoned")?.clone();
            assert_eq!(stale_calls.len(), stale_calls_expected, "{fault:?}");
            // The stop after a started runtime takes a fresh 10 s bound at the
            // moment it is called, never what remains of the 32 s start
            // deadline: that remainder may be spent (a hung `describe`).
            if let [_, (called, deadline)] = stale_calls[..] {
                assert!(deadline <= called + Duration::from_secs(10), "{fault:?}");
                assert!(deadline > called + Duration::from_secs(9), "{fault:?}");
            }
            inner.finish()?;
        }
        Ok(())
    }

    /// R11 §8.6: if the fresh runtime cannot be started, admission stays
    /// closed for the successor too, and the durable update is still
    /// acknowledged.
    #[test]
    fn a_failed_runtime_replacement_keeps_admission_closed() -> TestResult {
        let provider_directory = tempfile::tempdir()?;
        let provider_path = provider_directory.path().join("provider.sock");
        let _provider_listener = UnixListener::bind(&provider_path)?;
        let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let owner = fs::metadata(".")?.uid();
        let composition = RootSelectorComposition {
            service: RootSelectorService {
                admission_time: fixture_admission_time,
                admission: SelectorAdmission::for_test(admitted)?,
                transport: SelectedProviderTransport::new(ProviderTransport::from_path_for_test(
                    &provider_path,
                )?),
                peer_uid: owner,
                evaluation_namespaces: EvaluationNamespaceBindings::default(),
                recovery_directory: test_recovery_directory()?,
                recovery_owner: owner,
                diagnostics: recovery_pending::stderr_diagnostics(),
            },
            updates: Mutex::new(()),
            live_update_timeout: LIVE_UPDATE_TIMEOUT,
            lifecycle: Arc::new(InProcessProviderPort::refusing()),
            executable_digest: test_executable_digest,
        };
        let before = composition.service.transport.current()?;
        let closed = composition.service.admission.close_and_snapshot()?;
        let successor =
            crate::selector::installation::tests::admitted_state()?.authenticate_bootstrap()?;
        let acknowledgement = composition.replace_runtime(SynchronizedInstallationUpdate {
            admission: closed,
            successor,
            acknowledgement: vec![7, 8],
            cancelled_attempt_ids: Vec::new(),
        })?;
        assert_eq!(acknowledgement, vec![7, 8]);
        assert!(composition.service.admission.current().is_err());
        assert!(Arc::ptr_eq(
            &before,
            &composition.service.transport.current()?
        ));
        Ok(())
    }

    #[test]
    fn stopped_selector_servers_return_without_accepting_connections() -> TestResult {
        let provider_directory = tempfile::tempdir()?;
        let provider_path = provider_directory.path().join("provider.sock");
        let _provider_listener = UnixListener::bind(&provider_path)?;
        let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let owner = fs::metadata(".")?.uid();
        let composition = Arc::new(RootSelectorComposition {
            service: RootSelectorService {
                admission_time: fixture_admission_time,
                admission: SelectorAdmission::for_test(admitted)?,
                transport: SelectedProviderTransport::new(ProviderTransport::from_path_for_test(
                    &provider_path,
                )?),
                peer_uid: owner,
                evaluation_namespaces: EvaluationNamespaceBindings::default(),
                recovery_directory: test_recovery_directory()?,
                recovery_owner: owner,
                diagnostics: recovery_pending::stderr_diagnostics(),
            },
            updates: Mutex::new(()),
            live_update_timeout: LIVE_UPDATE_TIMEOUT,
            lifecycle: Arc::new(InProcessProviderPort::refusing()),
            executable_digest: test_executable_digest,
        });
        let administrator_fixture = ListenerTestDirectory::create()?;
        let administrator = OwnedAdministratorListener {
            inner: OwnedSelectorListener::bind_path(
                &administrator_fixture.socket,
                administrator_fixture.uid,
            )?,
        };
        let evaluator_fixture = ListenerTestDirectory::create()?;
        let evaluator =
            OwnedSelectorListener::bind_path(&evaluator_fixture.socket, evaluator_fixture.uid)?;
        let stopped = AtomicBool::new(true);
        serve_administrator(&administrator, &composition, &stopped)?;
        let mut workers = EvaluatorWorkers::default();
        serve_evaluator_connections(
            &evaluator,
            &administrator,
            &composition,
            &stopped,
            &mut workers,
        )?;

        let running = AtomicBool::new(false);
        let mut panicked_workers = EvaluatorWorkers::default();
        panicked_workers
            .handles
            .push(thread::spawn(|| std::panic::resume_unwind(Box::new(()))));
        while !panicked_workers.handles[0].is_finished() {
            thread::yield_now();
        }
        assert!(serve_evaluator_connections(
            &evaluator,
            &administrator,
            &composition,
            &running,
            &mut panicked_workers,
        )
        .is_err());

        fs::remove_file(&evaluator_fixture.socket)?;
        let evaluator_replacement = UnixListener::bind(&evaluator_fixture.socket)?;
        let mut workers = EvaluatorWorkers::default();
        assert!(serve_evaluator_connections(
            &evaluator,
            &administrator,
            &composition,
            &running,
            &mut workers,
        )
        .is_err());
        drop(evaluator_replacement);
        fs::remove_file(&evaluator_fixture.socket)?;

        fs::remove_file(&administrator_fixture.socket)?;
        let administrator_replacement = UnixListener::bind(&administrator_fixture.socket)?;
        assert!(serve_administrator(&administrator, &composition, &running).is_err());
        let mut workers = EvaluatorWorkers::default();
        assert!(serve_evaluator_connections(
            &evaluator,
            &administrator,
            &composition,
            &running,
            &mut workers,
        )
        .is_err());
        drop(administrator_replacement);
        fs::remove_file(&administrator_fixture.socket)?;

        // An administrator that hung up is refused without a challenge.
        let (client, server) = UnixStream::pair()?;
        drop(client);
        assert!(matches!(
            composition.update_installation(server),
            Err(InstallationUpdateError::Refused(_))
        ));
        Ok(())
    }

    struct RefuseRecovery {
        begun: usize,
        refusal: ProviderTransportError,
    }

    impl ProviderRequestAdmission for RefuseRecovery {
        fn begin(&mut self) -> Result<(), ProviderTransportError> {
            self.begun += 1;
            if self.begun == 1 {
                Ok(())
            } else {
                Err(self.refusal)
            }
        }

        fn entered(&mut self) {}
    }

    #[test]
    fn authenticated_grant_retains_namespace_when_recovery_generation_refuses() -> TestResult {
        for already_classified in [false, true] {
            let fixture =
                crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
            let directory = tempfile::tempdir()?;
            let socket = directory.path().join("provider.sock");
            let listener = UnixListener::bind(&socket)?;
            fs::set_permissions(&socket, fs::Permissions::from_mode(SOCKET_MODE))?;
            let transport = ProviderTransport::from_path_for_test(&socket)?;
            let evaluation_bytes = fixture.evaluation.to_canonical_cbor()?;
            let request_bytes = fixture.spx1.clone();
            let grant_bytes = fixture.agr1.clone();
            let grant = fixture.provider.authenticate_selector_grant(
                &grant_bytes,
                &fixture.request,
                &fixture.commitment,
            )?;
            let provider = thread::spawn(move || {
                (|| -> TestResult {
                    let mut stream = accept_test_connection(&listener)?;
                    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                    assert_eq!(read_frame(&mut stream)?, evaluation_bytes);
                    assert_eq!(read_frame(&mut stream)?, request_bytes);
                    write_frame(&mut stream, &grant_bytes)?;
                    let mut input = Vec::new();
                    stream.read_to_end(&mut input)?;
                    assert!(!input.is_empty());
                    // Lose the terminal only after the client authenticated AGR1.
                    Ok(())
                })()
                .map_err(|error| error.to_string())
            });
            let bindings = EvaluationNamespaceBindings::default();
            let expected_failure = if already_classified {
                PostAdmissionProviderFailure::EvidenceInvalid
            } else {
                PostAdmissionProviderFailure::TerminalUnavailable
            };
            let mut admission = RefuseRecovery {
                begun: 0,
                refusal: if already_classified {
                    ProviderTransportError::AfterAdmission {
                        agr1_digest: grant.grant_digest(),
                        failure: expected_failure,
                    }
                } else {
                    ProviderTransportError::BeforeAdmission
                },
            };
            let execution = bindings.execute_ordered(&fixture.evaluation, || {
                transport.execute_staged(
                    &fixture.provider,
                    &fixture.commitment,
                    &fixture.evaluation,
                    &fixture.spx1,
                    &mut std::io::Cursor::new(b"input"),
                    Duration::from_secs(5),
                    &mut admission,
                )
            })?;
            provider.join().map_err(|_| "provider thread panicked")??;
            assert!(!execution.conflict);
            assert!(matches!(
                &execution.result,
                Err(ProviderTransportError::AfterAdmission { agr1_digest, failure })
                    if *agr1_digest == grant.grant_digest()
                        && *failure == expected_failure
            ));
            assert_eq!(admission.begun, 2);
            assert!(provider_retains_namespace(&execution.result));
            let mut foreign = fixture.evaluation;
            foreign.implementation.organization_id = Some("foreign-owner".to_owned());
            refresh_request_digest(&mut foreign)?;
            assert!(
                bindings
                    .execute_ordered(&foreign, || Err(ProviderTransportError::BeforeAdmission))?
                    .conflict
            );
        }
        Ok(())
    }

    #[test]
    fn authenticated_grant_retains_namespace_when_recovery_returns_a_pre_admission_error(
    ) -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let directory = tempfile::tempdir()?;
        let socket = directory.path().join("provider.sock");
        let listener = UnixListener::bind(&socket)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(SOCKET_MODE))?;
        let transport = ProviderTransport::from_path_for_test(&socket)?;
        let evaluation_bytes = fixture.evaluation.to_canonical_cbor()?;
        let request_bytes = fixture.spx1.clone();
        let grant_bytes = fixture.agr1.clone();
        let error_bytes = fixture.spe1.clone();
        let grant = fixture.provider.authenticate_selector_grant(
            &grant_bytes,
            &fixture.request,
            &fixture.commitment,
        )?;
        let provider = thread::spawn(move || {
            (|| -> TestResult {
                let mut first = accept_test_connection(&listener)?;
                first.set_read_timeout(Some(Duration::from_secs(5)))?;
                first.set_write_timeout(Some(Duration::from_secs(5)))?;
                assert_eq!(read_frame(&mut first)?, evaluation_bytes);
                assert_eq!(read_frame(&mut first)?, request_bytes);
                write_frame(&mut first, &grant_bytes)?;
                let mut input = Vec::new();
                first.read_to_end(&mut input)?;
                assert!(!input.is_empty());
                drop(first);
                let mut recovery = accept_test_connection(&listener)?;
                recovery.set_read_timeout(Some(Duration::from_secs(5)))?;
                recovery.set_write_timeout(Some(Duration::from_secs(5)))?;
                assert_eq!(read_frame(&mut recovery)?, evaluation_bytes);
                assert_eq!(read_frame(&mut recovery)?, request_bytes);
                // Correctly signed SPE1 is still invalid after the retained AGR1.
                write_frame(&mut recovery, &error_bytes)?;
                Ok(())
            })()
            .map_err(|error| error.to_string())
        });
        let bindings = EvaluationNamespaceBindings::default();
        let execution = bindings.execute_ordered(&fixture.evaluation, || {
            transport.execute(
                &fixture.provider,
                &fixture.commitment,
                &fixture.evaluation,
                &fixture.spx1,
                b"input",
                Duration::from_secs(5),
            )
        })?;
        provider.join().map_err(|_| "provider thread panicked")??;
        assert!(!execution.conflict);
        assert!(matches!(
            &execution.result,
            Err(ProviderTransportError::AfterAdmission { agr1_digest, failure })
                if *agr1_digest == grant.grant_digest()
                    && *failure == PostAdmissionProviderFailure::EvidenceInvalid
        ));
        assert!(provider_retains_namespace(&execution.result));
        let mut foreign = fixture.evaluation;
        foreign.implementation.organization_id = Some("foreign-owner".to_owned());
        refresh_request_digest(&mut foreign)?;
        assert!(
            bindings
                .execute_ordered(&foreign, || Err(ProviderTransportError::BeforeAdmission))?
                .conflict
        );
        Ok(())
    }

    #[test]
    fn evaluation_namespace_binding_tracks_only_live_or_retained_requests() -> TestResult {
        let (request, _, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let bindings = EvaluationNamespaceBindings::default();
        let execution =
            bindings.execute_ordered(&request, || Err(ProviderTransportError::BeforeAdmission))?;
        assert!(!execution.conflict);
        assert!(matches!(
            execution.result,
            Err(ProviderTransportError::BeforeAdmission)
        ));

        let mut conflicting = request.clone();
        conflicting.implementation.organization_id = Some("conflicting-owner".to_owned());
        refresh_request_digest(&mut conflicting)?;
        let execution = bindings.execute_ordered(&conflicting, || {
            Err(ProviderTransportError::AfterAdmission {
                agr1_digest: [90; 32],
                failure: PostAdmissionProviderFailure::TerminalUnavailable,
            })
        })?;
        assert!(!execution.conflict);
        let execution = bindings.execute_ordered(&conflicting, || {
            Err(ProviderTransportError::BeforeAdmission)
        })?;
        assert!(!execution.conflict);
        let execution =
            bindings.execute_ordered(&request, || Err(ProviderTransportError::BeforeAdmission))?;
        assert!(execution.conflict);

        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        assert!(!provider_retains_namespace(&Ok(
            AuthenticatedProviderTerminal::Error(fixture.spe1.clone())
        )));
        assert!(provider_retains_namespace(&Ok(
            AuthenticatedProviderTerminal::Error(
                fixture.request_identity_conflict_for(&fixture.spx1)?
            )
        )));
        assert!(provider_retains_namespace(&Ok(
            AuthenticatedProviderTerminal::Error(b"invalid".to_vec())
        )));
        Ok(())
    }

    #[test]
    fn namespace_generation_retirement_preserves_live_leases_until_release() -> TestResult {
        let (request, _, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let bindings = Arc::new(EvaluationNamespaceBindings::default());
        let lease = bindings.acquire(&request)?;

        bindings.retire_previous_generation()?;
        let waiting_bindings = Arc::clone(&bindings);
        let waiter = std::thread::spawn(move || {
            let lease = waiting_bindings.acquire(&request)?;
            waiting_bindings.release(lease, false)
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while bindings.waiting.load(Ordering::Acquire) == 0 {
            if std::time::Instant::now() >= deadline {
                return Err("retired namespace waiter did not block".into());
            }
            std::thread::yield_now();
        }
        bindings.release(lease, true)?;
        waiter.join().map_err(|_| "namespace waiter panicked")??;
        Ok(())
    }

    #[test]
    fn evaluation_namespace_binding_wakes_a_waiting_conflict() -> TestResult {
        let (request, _, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let bindings = std::sync::Arc::new(EvaluationNamespaceBindings::default());
        let lease = bindings.acquire(&request)?;
        let mut next_request = request;
        next_request.implementation.organization_id = Some("next-owner".to_owned());
        refresh_request_digest(&mut next_request)?;

        let waiting_bindings = std::sync::Arc::clone(&bindings);
        let waiter = std::thread::spawn(move || {
            let lease = waiting_bindings.acquire(&next_request)?;
            waiting_bindings.release(lease, false)
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while bindings.waiting.load(Ordering::Acquire) == 0 {
            if std::time::Instant::now() >= deadline {
                return Err("namespace waiter did not block".into());
            }
            std::thread::yield_now();
        }
        bindings.release(lease, false)?;
        waiter.join().map_err(|_| "namespace waiter panicked")??;
        Ok(())
    }

    #[test]
    fn poisoned_namespace_state_fails_closed_on_acquire_and_release() -> TestResult {
        let (request, _, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let acquire_bindings = EvaluationNamespaceBindings::default();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = acquire_bindings
                .states
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new(()));
        }))
        .is_err());
        assert!(matches!(
            acquire_bindings.acquire(&request),
            Err(SelectorBoundaryError::SelectorUnavailable)
        ));

        let release_bindings = EvaluationNamespaceBindings::default();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = release_bindings
                .states
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new(()));
        }))
        .is_err());
        let mut namespace = [0; 14];
        namespace.copy_from_slice(&request.request_id[..14]);
        assert_eq!(
            release_bindings.release(
                EvaluationNamespaceLease {
                    namespace,
                    request_digest: request.request_digest,
                    conflict: false,
                },
                false,
            ),
            Err(SelectorBoundaryError::SelectorUnavailable)
        );
        Ok(())
    }

    #[test]
    fn evaluation_namespace_binding_is_bounded() -> TestResult {
        let (mut request, _, _) = crate::selector::installation::tests::root_selector_fixture()?;
        request.request_id[..14].fill(u8::MAX);
        let states = (0..MAX_RETAINED_EVALUATION_NAMESPACES)
            .map(|index| {
                let mut namespace = [0; 14];
                namespace[..8].copy_from_slice(&u64::try_from(index)?.to_be_bytes());
                Ok((
                    namespace,
                    EvaluationNamespaceState {
                        request_digest: [1; 32],
                        live_requests: 0,
                        retained: true,
                        retired: false,
                    },
                ))
            })
            .collect::<Result<BTreeMap<_, _>, Box<dyn std::error::Error>>>()?;
        let bindings = EvaluationNamespaceBindings {
            states: Mutex::new(states),
            changed: Condvar::new(),
            waiting: AtomicUsize::new(0),
        };
        assert!(matches!(
            bindings.execute_ordered(&request, || Err(ProviderTransportError::BeforeAdmission)),
            Err(SelectorBoundaryError::SelectorUnavailable)
        ));
        Ok(())
    }

    #[test]
    fn selector_admission_capacity_and_release_edges_fail_closed() -> TestResult {
        let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let admission = SelectorAdmission::for_test(admitted)?;
        let current = admission.current()?;
        {
            let mut state = admission
                .state
                .lock()
                .map_err(|_| "admission lock poisoned")?;
            for index in 0..(MAX_RETAINED_EVALUATION_NAMESPACES - 1) {
                let mut attempt = [0; 16];
                attempt[..8].copy_from_slice(&u64::try_from(index + 1)?.to_be_bytes());
                state
                    .attempts
                    .insert(attempt, AttemptAdmissionState::default());
            }
            state
                .attempts
                .insert([1; 16], AttemptAdmissionState::default());
        }
        assert!(matches!(
            admission.acquire([u8::MAX; 16]),
            Err(SelectorBoundaryError::SelectorUnavailable)
        ));
        admission.release([1; 16], &current);
        assert_eq!(
            admission
                .state
                .lock()
                .map_err(|_| "admission lock poisoned")?
                .attempts
                .len(),
            MAX_RETAINED_EVALUATION_NAMESPACES
        );
        admission
            .state
            .lock()
            .map_err(|_| "admission lock poisoned")?
            .attempts
            .get_mut(&[1; 16])
            .ok_or("retained admission missing")?
            .active_requests = 1;
        admission.release([1; 16], &current);
        assert_eq!(
            admission
                .state
                .lock()
                .map_err(|_| "admission lock poisoned")?
                .attempts
                .len(),
            MAX_RETAINED_EVALUATION_NAMESPACES - 1
        );

        let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let poisoned = SelectorAdmission::for_test(admitted)?;
        let previous = poisoned.current()?;
        let (_, successor, _) = crate::selector::installation::tests::root_selector_fixture()?;
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = poisoned
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new(()));
        }))
        .is_err());
        assert!(poisoned.acquire([1; 16]).is_err());
        assert!(poisoned.current().is_err());
        assert!(poisoned.close().is_err());
        assert!(poisoned.close_and_snapshot().is_err());
        assert!(poisoned.reopen_previous(&previous).is_err());
        let runtime = successor_runtime(&successor)?;
        assert!(poisoned
            .admit_successor(&previous, successor, runtime, &[])
            .is_err());
        assert!(poisoned.retire_previous(&previous).is_err());
        assert!(matches!(
            poisoned.begin_provider_execution([1; 16], &previous),
            Err(ProviderTransportError::BeforeAdmission)
        ));
        assert!(poisoned.retain_provider_state([1; 16]).is_err());
        poisoned.finish_provider_entry([1; 16], false);
        poisoned.release([1; 16], &previous);

        let poisoned_namespaces = EvaluationNamespaceBindings::default();
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = poisoned_namespaces
                .states
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new(()));
        }))
        .is_err());
        assert!(poisoned_namespaces.retire_previous_generation().is_err());
        Ok(())
    }

    /// The control half of a test double that scripts only `execute`: the
    /// provider is unreachable.
    macro_rules! unreachable_control {
        () => {
            fn cancel(
                &self,
                _admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
                _request: &SandboxCancelRequest,
                _bytes: &[u8],
                _accepted_spy1_digest: Option<[u8; 32]>,
                _timeout: Duration,
            ) -> Result<AuthenticatedCancellation, ProviderControlError> {
                Err(ProviderControlError::Boundary(
                    SelectorBoundaryError::SelectorUnavailable,
                ))
            }

            fn reconcile(
                &self,
                _admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
                _request: &SandboxReconcileRequest,
                _bytes: &[u8],
                _accepted: Option<&ReconciliationEvidenceFields>,
                _timeout: Duration,
            ) -> Result<AuthenticatedReconciliation, ProviderControlError> {
                Err(ProviderControlError::Boundary(
                    SelectorBoundaryError::SelectorUnavailable,
                ))
            }
        };
    }

    struct FixedProviderExecutor(
        Mutex<Option<Result<AuthenticatedProviderTerminal, ProviderTransportError>>>,
    );

    impl ProviderExecutor for FixedProviderExecutor {
        fn execute(
            &self,
            _admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
            _commitment: &crate::sandbox_provider_protocol::SelectorGrantCommitment,
            _evaluation: &crate::evaluator_protocol::EvaluationRequest,
            _spx1: &[u8],
            _input: &mut dyn ReadSeek,
            _watchdog: Duration,
            admission: &mut dyn ProviderRequestAdmission,
        ) -> Result<AuthenticatedProviderTerminal, ProviderTransportError> {
            admission.begin()?;
            admission.entered();
            self.0
                .lock()
                .map_err(|_| ProviderTransportError::BeforeAdmission)?
                .take()
                .ok_or(ProviderTransportError::BeforeAdmission)?
        }

        unreachable_control!();
    }

    struct SequencedProviderExecutor(
        Mutex<VecDeque<Result<AuthenticatedProviderTerminal, ProviderTransportError>>>,
    );

    impl ProviderExecutor for SequencedProviderExecutor {
        fn execute(
            &self,
            _admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
            _commitment: &crate::sandbox_provider_protocol::SelectorGrantCommitment,
            _evaluation: &crate::evaluator_protocol::EvaluationRequest,
            _spx1: &[u8],
            _input: &mut dyn ReadSeek,
            _watchdog: Duration,
            admission: &mut dyn ProviderRequestAdmission,
        ) -> Result<AuthenticatedProviderTerminal, ProviderTransportError> {
            admission.begin()?;
            admission.entered();
            self.0
                .lock()
                .map_err(|_| ProviderTransportError::BeforeAdmission)?
                .pop_front()
                .ok_or(ProviderTransportError::BeforeAdmission)?
        }

        unreachable_control!();
    }

    struct OrderedProviderExecutor {
        first_digest: [u8; 32],
        entered: std::sync::mpsc::Sender<[u8; 32]>,
        release_first: std::sync::Arc<(Mutex<bool>, Condvar)>,
    }

    impl ProviderExecutor for OrderedProviderExecutor {
        fn execute(
            &self,
            _admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
            _commitment: &crate::sandbox_provider_protocol::SelectorGrantCommitment,
            _evaluation: &crate::evaluator_protocol::EvaluationRequest,
            spx1: &[u8],
            _input: &mut dyn ReadSeek,
            _watchdog: Duration,
            admission: &mut dyn ProviderRequestAdmission,
        ) -> Result<AuthenticatedProviderTerminal, ProviderTransportError> {
            admission.begin()?;
            admission.entered();
            let request = SandboxExecuteRequest::from_canonical_cbor(spx1)
                .map_err(|_| ProviderTransportError::BeforeAdmission)?;
            let digest = request.authority.evr1_digest;
            self.entered
                .send(digest)
                .map_err(|_| ProviderTransportError::BeforeAdmission)?;
            if digest == self.first_digest {
                let (released, changed) = &*self.release_first;
                let mut released = released
                    .lock()
                    .map_err(|_| ProviderTransportError::BeforeAdmission)?;
                while !*released {
                    released = changed
                        .wait(released)
                        .map_err(|_| ProviderTransportError::BeforeAdmission)?;
                }
                drop(released);
                return Err(ProviderTransportError::AfterAdmission {
                    agr1_digest: [93; 32],
                    failure: PostAdmissionProviderFailure::TerminalUnavailable,
                });
            }
            Err(ProviderTransportError::BeforeAdmission)
        }

        unreachable_control!();
    }

    #[test]
    fn provider_synchronization_fails_closed_when_host_state_is_lost() -> TestResult {
        let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let sync_directory = tempfile::tempdir()?;
        let sync_path = sync_directory.path().join("provider-control.sock");
        let sync_listener = UnixListener::bind(&sync_path)?;
        fs::set_permissions(&sync_path, fs::Permissions::from_mode(SOCKET_MODE))?;
        let sync_provider = std::thread::spawn(move || -> std::io::Result<()> {
            let (stream, _) = sync_listener.accept()?;
            drop(stream);
            Ok(())
        });
        let sync_transport = ProviderTransport::from_path_for_test(&sync_path)?;
        assert!(synchronize_fixed_provider(
            &sync_transport,
            &admitted,
            RevocationSynchronizationIds {
                request_id: SynchronizationRequestId(rand::random()),
                selector_nonce: SynchronizationNonce(rand::random()),
            },
        )
        .is_err());
        sync_provider
            .join()
            .map_err(|_| "provider synchronization thread panicked")??;
        Ok(())
    }

    #[test]
    fn request_reader_covers_the_normal_framed_boundary() -> TestResult {
        let (request, _, resolved) = crate::selector::installation::tests::root_selector_fixture()?;
        let encoded = encoded_request(&request, resolved.attempt())?;
        let (mut client, mut server) = UnixStream::pair()?;
        client.write_all(&u32::try_from(encoded.control.len())?.to_be_bytes())?;
        client.write_all(&encoded.control)?;
        client.write_all(&encoded.attempt_stream)?;
        client.shutdown(std::net::Shutdown::Write)?;
        let StagedSelectorRequest { decoded, mut input } =
            read_selector_request(&mut server).map_err(|()| "read failed")?;
        assert_eq!(decoded.request.request_digest, request.request_digest);
        let mut staged = Vec::new();
        input.as_file_mut().seek(SeekFrom::Start(0))?;
        input.as_file_mut().read_to_end(&mut staged)?;
        assert_eq!(staged, encoded.attempt_stream);
        Ok(())
    }

    #[test]
    fn post_admission_provider_failures_retain_the_authenticated_grant(
    ) -> Result<(), crate::evaluator::AdapterError> {
        for code in [
            SandboxLocalErrorCode::ProviderTerminalUnavailable,
            SandboxLocalErrorCode::ProviderEvidenceInvalid,
        ] {
            let error = post_admission_provider_error([1; 16], [2; 16], [3; 32], code);
            assert_eq!(error.phase, SandboxLocalErrorPhase::AfterAdmission);
            assert_eq!(error.operation, Some(SandboxProviderOperation::Execute));
            assert_eq!(error.request_id, Some([1; 16]));
            assert_eq!(error.attempt_id, Some([2; 16]));
            assert_eq!(error.agr1_digest, Some([3; 32]));
            assert_eq!(error.code, code);
            let encoded = encode_local_error_reply(&error)?;
            assert!(encoded.trailing.is_empty());
            assert_eq!(
                SandboxLocalError::from_canonical_cbor(&encoded.control)
                    .map_err(|_| crate::evaluator::AdapterError::ProtocolFailure)?,
                error
            );
        }
        Ok(())
    }

    #[test]
    fn selector_execute_request_binds_every_root_owned_authority() -> TestResult {
        let (request, admitted, resolved) =
            crate::selector::installation::tests::root_selector_fixture()?;
        let requirement = request
            .sandbox_requirement
            .as_ref()
            .ok_or("sandbox requirement missing")?;
        let encoded = encoded_request(&request, resolved.attempt())?;
        let decoded = decode_request(&encoded.control, &encoded.attempt_stream)
            .map_err(|error| format!("selector request decode failed: {error:?}"))?;
        let bytes = selector_execute_bytes(&admitted, &decoded, &resolved)?;
        let execute = SandboxExecuteRequest::from_canonical_cbor(&bytes)?;

        assert_eq!(execute.request.request_id, decoded.provider_request_id);
        assert_eq!(execute.request.apt1_digest, requirement.apt1_digest);
        assert_eq!(execute.request.policy_epoch, requirement.policy_epoch);
        assert_ne!(execute.request.nonce, [0; 16]);
        assert_eq!(execute.attempt_id, decoded.attempt_id);
        assert_eq!(execute.authority.evr1_digest, request.request_digest);
        assert_eq!(execute.authority.cpf1_digest, resolved.profile_digest());
        assert_eq!(execute.authority.cfb1_digest, resolved.bundle_digest());
        assert_eq!(
            execute.authority.fixture_contract_digest,
            resolved.fixture_contract_digest()
        );
        assert_eq!(
            execute.authority.fixture_digest,
            resolved.attempt().fixture_digest
        );
        assert_eq!(
            execute.authority.execution_profile_digest,
            request.execution_profile_digest
        );
        assert_eq!(execute.capability_ids, resolved.attempt().capability_ids);
        assert_eq!(execute.adapter_input, decoded.input_descriptor());
        let selected = selected_image_and_launch(&admitted, requirement, FIXTURE_ADMISSION_TIME)?;
        assert_eq!(
            selected.0.image.manifest().manifest_digest,
            requirement.sim1_digest
        );
        assert_ne!(fresh_selector_id()?, [0; 16]);

        let mut missing_image = requirement.clone();
        missing_image.sim1_digest = [0; 32];
        assert!(
            selected_image_and_launch(&admitted, &missing_image, FIXTURE_ADMISSION_TIME).is_err()
        );
        let mut missing_policy = requirement.clone();
        missing_policy.lps1_digest = [0; 32];
        assert!(
            selected_image_and_launch(&admitted, &missing_policy, FIXTURE_ADMISSION_TIME).is_err()
        );
        Ok(())
    }

    #[test]
    fn selector_service_returns_closed_errors_before_provider_execution() -> TestResult {
        let (request, admitted, resolved) =
            crate::selector::installation::tests::root_selector_fixture()?;
        let provider_directory = tempfile::tempdir()?;
        let provider_path = provider_directory.path().join("provider.sock");
        let provider_listener = UnixListener::bind(&provider_path)?;
        let transport = ProviderTransport::from_path_for_test(&provider_path)?;
        let service = RootSelectorService {
            admission_time: fixture_admission_time,
            admission: SelectorAdmission::for_test(admitted)?,
            transport,
            peer_uid: fs::metadata(".")?.uid(),
            evaluation_namespaces: EvaluationNamespaceBindings::default(),
            recovery_directory: test_recovery_directory()?,
            recovery_owner: fs::metadata(".")?.uid(),
            diagnostics: recovery_pending::stderr_diagnostics(),
        };

        let mut without_requirement = request.clone();
        without_requirement.sandbox_requirement = None;
        refresh_request_digest(&mut without_requirement)?;
        assert_service_error(
            &service,
            &without_requirement,
            resolved.attempt(),
            SandboxLocalErrorCode::PolicyUnavailable,
        )?;

        let mut foreign_attempt = resolved.attempt().clone();
        foreign_attempt.case_id = "foreign-case".to_owned();
        assert_service_error(
            &service,
            &request,
            &foreign_attempt,
            SandboxLocalErrorCode::RequestAuthorityMismatch,
        )?;

        let mut missing_image = request.clone();
        missing_image
            .sandbox_requirement
            .as_mut()
            .ok_or("sandbox requirement missing")?
            .sim1_digest = [99; 32];
        refresh_request_digest(&mut missing_image)?;
        assert_service_error(
            &service,
            &missing_image,
            resolved.attempt(),
            SandboxLocalErrorCode::PolicyUnavailable,
        )?;

        let mut foreign_capability = request.clone();
        foreign_capability
            .sandbox_requirement
            .as_mut()
            .ok_or("sandbox requirement missing")?
            .required_provider_capability
            .capability_id = "foreign-capability".to_owned();
        refresh_request_digest(&mut foreign_capability)?;
        assert_service_error(
            &service,
            &foreign_capability,
            resolved.attempt(),
            SandboxLocalErrorCode::RequestAuthorityMismatch,
        )?;

        drop(provider_listener);
        assert_service_error(
            &service,
            &request,
            resolved.attempt(),
            SandboxLocalErrorCode::ProviderUnavailable,
        )?;

        service.admission.close()?;
        assert_service_error(
            &service,
            &request,
            resolved.attempt(),
            SandboxLocalErrorCode::ProviderUnavailable,
        )?;
        Ok(())
    }

    #[test]
    fn selector_service_maps_each_provider_transport_failure_class() -> TestResult {
        let cases: [(
            Result<AuthenticatedProviderTerminal, ProviderTransportError>,
            SandboxLocalErrorCode,
        ); 3] = [
            (
                Err(ProviderTransportError::BeforeAdmission),
                SandboxLocalErrorCode::ProviderUnavailable,
            ),
            (
                Err(ProviderTransportError::AfterAdmission {
                    agr1_digest: [91; 32],
                    failure: PostAdmissionProviderFailure::TerminalUnavailable,
                }),
                SandboxLocalErrorCode::ProviderTerminalUnavailable,
            ),
            (
                Err(ProviderTransportError::AfterAdmission {
                    agr1_digest: [92; 32],
                    failure: PostAdmissionProviderFailure::EvidenceInvalid,
                }),
                SandboxLocalErrorCode::ProviderEvidenceInvalid,
            ),
        ];
        for (result, expected) in cases {
            let (request, admitted, resolved) =
                crate::selector::installation::tests::root_selector_fixture()?;
            let service = RootSelectorService {
                admission_time: fixture_admission_time,
                admission: SelectorAdmission::for_test(admitted)?,
                transport: FixedProviderExecutor(Mutex::new(Some(result))),
                peer_uid: fs::metadata(".")?.uid(),
                evaluation_namespaces: EvaluationNamespaceBindings::default(),
                recovery_directory: test_recovery_directory()?,
                recovery_owner: fs::metadata(".")?.uid(),
                diagnostics: recovery_pending::stderr_diagnostics(),
            };
            assert_service_error(&service, &request, resolved.attempt(), expected)?;
        }
        Ok(())
    }

    #[test]
    fn selector_service_releases_namespace_after_pre_admission_failure() -> TestResult {
        let (request, admitted, resolved) =
            crate::selector::installation::tests::root_selector_fixture()?;
        let mut conflicting = request.clone();
        conflicting.implementation.organization_id = Some("conflicting-owner".to_owned());
        refresh_request_digest(&mut conflicting)?;
        let transport = SequencedProviderExecutor(Mutex::new(VecDeque::from([
            Err(ProviderTransportError::BeforeAdmission),
            Err(ProviderTransportError::AfterAdmission {
                agr1_digest: [94; 32],
                failure: PostAdmissionProviderFailure::TerminalUnavailable,
            }),
        ])));
        let service = RootSelectorService {
            admission_time: fixture_admission_time,
            admission: SelectorAdmission::for_test(admitted)?,
            transport,
            peer_uid: fs::metadata(".")?.uid(),
            evaluation_namespaces: EvaluationNamespaceBindings::default(),
            recovery_directory: test_recovery_directory()?,
            recovery_owner: fs::metadata(".")?.uid(),
            diagnostics: recovery_pending::stderr_diagnostics(),
        };
        assert_service_error(
            &service,
            &request,
            resolved.attempt(),
            SandboxLocalErrorCode::ProviderUnavailable,
        )?;
        assert_service_error(
            &service,
            &conflicting,
            resolved.attempt(),
            SandboxLocalErrorCode::ProviderTerminalUnavailable,
        )?;
        Ok(())
    }

    #[test]
    fn selector_service_orders_conflicting_namespaces_before_provider_dispatch() -> TestResult {
        let (request, admitted, resolved) =
            crate::selector::installation::tests::root_selector_fixture()?;
        let mut conflicting = request.clone();
        conflicting.implementation.organization_id = Some("conflicting-owner".to_owned());
        refresh_request_digest(&mut conflicting)?;
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let release_first = std::sync::Arc::new((Mutex::new(false), Condvar::new()));
        let service = std::sync::Arc::new(RootSelectorService {
            admission_time: fixture_admission_time,
            admission: SelectorAdmission::for_test(admitted)?,
            transport: OrderedProviderExecutor {
                first_digest: request.request_digest,
                entered: entered_tx,
                release_first: std::sync::Arc::clone(&release_first),
            },
            peer_uid: fs::metadata(".")?.uid(),
            evaluation_namespaces: EvaluationNamespaceBindings::default(),
            recovery_directory: test_recovery_directory()?,
            recovery_owner: fs::metadata(".")?.uid(),
            diagnostics: recovery_pending::stderr_diagnostics(),
        });

        std::thread::scope(|scope| -> TestResult {
            let first_service = std::sync::Arc::clone(&service);
            let first_request = &request;
            let attempt = resolved.attempt();
            let first = scope.spawn(move || {
                assert_service_error(
                    &first_service,
                    first_request,
                    attempt,
                    SandboxLocalErrorCode::ProviderTerminalUnavailable,
                )
                .map_err(|error| error.to_string())
            });
            let first_entered = entered_rx.recv_timeout(Duration::from_secs(1));
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let conflicting_service = std::sync::Arc::clone(&service);
            let conflicting_request = &conflicting;
            let contender = scope.spawn(move || {
                started_tx.send(()).map_err(|error| error.to_string())?;
                assert_service_error(
                    &conflicting_service,
                    conflicting_request,
                    attempt,
                    SandboxLocalErrorCode::ProviderUnavailable,
                )
                .map_err(|error| error.to_string())
            });
            let contender_started = started_rx.recv_timeout(Duration::from_secs(1));
            let overtaking = entered_rx.recv_timeout(Duration::from_millis(100));
            let (released, changed) = &*release_first;
            *released.lock().map_err(|_| "release lock poisoned")? = true;
            changed.notify_all();
            assert_eq!(first_entered?, request.request_digest);
            contender_started?;
            assert!(overtaking.is_err());
            assert_eq!(
                entered_rx.recv_timeout(Duration::from_secs(1))?,
                conflicting.request_digest
            );
            first.join().map_err(|_| "first request panicked")??;
            contender
                .join()
                .map_err(|_| "conflicting request panicked")??;
            Ok(())
        })
    }

    #[test]
    fn namespace_conflict_rejects_provider_admission_as_invalid_evidence() -> TestResult {
        let (request, admitted, resolved) =
            crate::selector::installation::tests::root_selector_fixture()?;
        let evaluation_namespaces = EvaluationNamespaceBindings::default();
        let execution = evaluation_namespaces.execute_ordered(&request, || {
            Err(ProviderTransportError::AfterAdmission {
                agr1_digest: [93; 32],
                failure: PostAdmissionProviderFailure::TerminalUnavailable,
            })
        })?;
        assert!(!execution.conflict);
        let mut conflicting = request;
        conflicting.implementation.organization_id = Some("conflicting-owner".to_owned());
        refresh_request_digest(&mut conflicting)?;
        let service = RootSelectorService {
            admission_time: fixture_admission_time,
            admission: SelectorAdmission::for_test(admitted)?,
            transport: FixedProviderExecutor(Mutex::new(Some(Err(
                ProviderTransportError::AfterAdmission {
                    agr1_digest: [94; 32],
                    failure: PostAdmissionProviderFailure::TerminalUnavailable,
                },
            )))),
            peer_uid: fs::metadata(".")?.uid(),
            evaluation_namespaces,
            recovery_directory: test_recovery_directory()?,
            recovery_owner: fs::metadata(".")?.uid(),
            diagnostics: recovery_pending::stderr_diagnostics(),
        };
        assert_service_error(
            &service,
            &conflicting,
            resolved.attempt(),
            SandboxLocalErrorCode::ProviderEvidenceInvalid,
        )?;
        Ok(())
    }

    #[test]
    fn selector_service_closes_an_invalid_authenticated_execution() -> TestResult {
        let (request, admitted, resolved) =
            crate::selector::installation::tests::root_selector_fixture()?;
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let execution = AuthenticatedProviderExecution::from_test_frames(
            fixture.agr1,
            fixture.spr1,
            fixture.spy1,
            fixture.sau1,
            None,
        );
        let service = RootSelectorService {
            admission_time: fixture_admission_time,
            admission: SelectorAdmission::for_test(admitted)?,
            transport: FixedProviderExecutor(Mutex::new(Some(Ok(
                AuthenticatedProviderTerminal::Execution(execution),
            )))),
            peer_uid: fs::metadata(".")?.uid(),
            evaluation_namespaces: EvaluationNamespaceBindings::default(),
            recovery_directory: test_recovery_directory()?,
            recovery_owner: fs::metadata(".")?.uid(),
            diagnostics: recovery_pending::stderr_diagnostics(),
        };
        assert_service_error(
            &service,
            &request,
            resolved.attempt(),
            SandboxLocalErrorCode::ProviderEvidenceInvalid,
        )?;
        Ok(())
    }

    #[test]
    fn selector_service_writes_an_authenticated_provider_error() -> TestResult {
        let (request, admitted, resolved) =
            crate::selector::installation::tests::root_selector_fixture()?;
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let service = RootSelectorService {
            admission_time: fixture_admission_time,
            admission: SelectorAdmission::for_test(admitted)?,
            transport: FixedProviderExecutor(Mutex::new(Some(Ok(
                AuthenticatedProviderTerminal::Error(fixture.spe1),
            )))),
            peer_uid: fs::metadata(".")?.uid(),
            evaluation_namespaces: EvaluationNamespaceBindings::default(),
            recovery_directory: test_recovery_directory()?,
            recovery_owner: fs::metadata(".")?.uid(),
            diagnostics: recovery_pending::stderr_diagnostics(),
        };
        let encoded = encoded_request(&request, resolved.attempt())?;
        let (mut client, server) = UnixStream::pair()?;
        client.write_all(&u32::try_from(encoded.control.len())?.to_be_bytes())?;
        client.write_all(&encoded.control)?;
        client.write_all(&encoded.attempt_stream)?;
        client.shutdown(std::net::Shutdown::Write)?;
        service.handle_connection(server)?;
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix)?;
        let mut control = vec![0; usize::try_from(u32::from_be_bytes(prefix))?];
        client.read_exact(&mut control)?;
        assert!(!control.is_empty());
        Ok(())
    }

    /// What the selector did toward the provider and the evaluator.
    #[derive(Default)]
    struct Seen {
        calls: Vec<&'static str>,
        /// Per control request: whether the evaluator already saw EOF.
        eof_before_control: Vec<bool>,
        /// The bytes the evaluator received before each EOF.
        reply: Vec<u8>,
        /// How many times the provider's execute ran.
        executed: usize,
        /// Each SCQ1: the attempt ID and the AGR1 digest it named.
        cancelled: Vec<([u8; 16], [u8; 32])>,
        /// Each SRQ1: the attempt ID, the AGR1 digest it named and the
        /// digests the selector recomputed the tuple from.
        reconciled: Vec<([u8; 16], [u8; 32], Option<ReconciliationEvidenceFields>)>,
    }

    /// Records which control requests the selector sent, observes the
    /// evaluator's end at each, and answers each as an unreachable provider.
    struct RecordingExecutor {
        inner: FixedProviderExecutor,
        seen: Arc<Mutex<Seen>>,
        evaluator: Mutex<Option<UnixStream>>,
    }

    impl RecordingExecutor {
        fn observe(&self, call: &'static str) {
            let mut seen = self
                .seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            seen.calls.push(call);
            let mut evaluator = self
                .evaluator
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(evaluator) = evaluator.as_mut() {
                evaluator
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .ok();
                let mut bytes = Vec::new();
                let eof = evaluator.read_to_end(&mut bytes).is_ok();
                seen.reply.extend(bytes);
                seen.eof_before_control.push(eof);
            }
        }
    }

    impl ProviderExecutor for RecordingExecutor {
        fn execute(
            &self,
            admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
            commitment: &crate::sandbox_provider_protocol::SelectorGrantCommitment,
            evaluation: &crate::evaluator_protocol::EvaluationRequest,
            spx1: &[u8],
            input: &mut dyn ReadSeek,
            watchdog: Duration,
            admission: &mut dyn ProviderRequestAdmission,
        ) -> Result<AuthenticatedProviderTerminal, ProviderTransportError> {
            self.seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .executed += 1;
            self.inner.execute(
                admitted, commitment, evaluation, spx1, input, watchdog, admission,
            )
        }

        fn cancel(
            &self,
            admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
            request: &SandboxCancelRequest,
            bytes: &[u8],
            accepted_spy1_digest: Option<[u8; 32]>,
            timeout: Duration,
        ) -> Result<AuthenticatedCancellation, ProviderControlError> {
            self.observe("cancel");
            self.seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .cancelled
                .push((request.attempt_id, request.agr1_digest));
            self.inner
                .cancel(admitted, request, bytes, accepted_spy1_digest, timeout)
        }

        fn reconcile(
            &self,
            admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
            request: &SandboxReconcileRequest,
            bytes: &[u8],
            accepted: Option<&ReconciliationEvidenceFields>,
            timeout: Duration,
        ) -> Result<AuthenticatedReconciliation, ProviderControlError> {
            self.observe(if accepted.is_some() {
                "reconcile-recomputed"
            } else {
                "reconcile-unverified"
            });
            self.seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .reconciled
                .push((request.attempt_id, request.agr1_digest, accepted.copied()));
            self.inner
                .reconcile(admitted, request, bytes, accepted, timeout)
        }
    }

    #[derive(Clone, Default)]
    struct SharedSink(Arc<Mutex<Vec<u8>>>);

    impl SharedSink {
        fn text(&self) -> String {
            String::from_utf8_lossy(
                &self
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
            .into_owned()
        }
    }

    impl Write for SharedSink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// One request through a service whose provider yields `result`, and what
    /// the selector did toward the provider and the evaluator, and its
    /// diagnostics.
    fn control_after(
        result: Result<AuthenticatedProviderTerminal, ProviderTransportError>,
    ) -> TestResult<(Seen, String)> {
        control_with(result, false)
    }

    /// As [`control_after`]; with `conflicting`, the request names a
    /// namespace that another EVR1 already holds.
    fn control_with(
        result: Result<AuthenticatedProviderTerminal, ProviderTransportError>,
        conflicting: bool,
    ) -> TestResult<(Seen, String)> {
        let (request, admitted, resolved) =
            crate::selector::installation::tests::root_selector_fixture()?;
        let namespaces = EvaluationNamespaceBindings::default();
        let request = if conflicting {
            namespaces.execute_ordered(&request, || {
                Err(ProviderTransportError::AfterAdmission {
                    agr1_digest: [93; 32],
                    failure: PostAdmissionProviderFailure::TerminalUnavailable,
                })
            })?;
            let mut other = request;
            other.implementation.organization_id = Some("conflicting-owner".to_owned());
            refresh_request_digest(&mut other)?;
            other
        } else {
            request
        };
        let seen = Arc::new(Mutex::new(Seen::default()));
        let sink = SharedSink::default();
        let encoded = encoded_request(&request, resolved.attempt())?;
        let (mut client, server) = UnixStream::pair()?;
        let service = RootSelectorService {
            admission_time: fixture_admission_time,
            admission: SelectorAdmission::for_test(admitted)?,
            transport: RecordingExecutor {
                inner: FixedProviderExecutor(Mutex::new(Some(result))),
                seen: Arc::clone(&seen),
                evaluator: Mutex::new(Some(client.try_clone()?)),
            },
            peer_uid: fs::metadata(".")?.uid(),
            evaluation_namespaces: namespaces,
            recovery_directory: test_recovery_directory()?,
            recovery_owner: fs::metadata(".")?.uid(),
            diagnostics: Mutex::new(Box::new(sink.clone())),
        };
        client.write_all(&u32::try_from(encoded.control.len())?.to_be_bytes())?;
        client.write_all(&encoded.control)?;
        client.write_all(&encoded.attempt_stream)?;
        client.shutdown(std::net::Shutdown::Write)?;
        service.handle_connection(server)?;
        let mut seen = std::mem::take(&mut *seen.lock().map_err(|_| "seen poisoned")?);
        // Whatever no control request consumed: the reply when none was sent.
        client.set_read_timeout(Some(Duration::from_secs(5)))?;
        client.read_to_end(&mut seen.reply)?;
        Ok((seen, sink.text()))
    }

    #[test]
    fn the_selector_reconciles_after_the_evaluator_saw_the_terminal_and_eof() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let execution = AuthenticatedProviderExecution::from_test_frames(
            fixture.agr1,
            fixture.spr1,
            fixture.spy1,
            fixture.sau1,
            None,
        );
        let (seen, diagnostics) =
            control_after(Ok(AuthenticatedProviderTerminal::Execution(execution)))?;
        // One exact repeat after the unreachable provider, with the tuple recomputed.
        assert_eq!(seen.calls, ["reconcile-recomputed", "reconcile-recomputed"]);
        // Each names the attempt and AGR1, and carries the digests that
        // `from_test_frames` fixes.
        let attempt = seen
            .reconciled
            .first()
            .map(|sent| sent.0)
            .ok_or("no SRQ1")?;
        let accepted = ReconciliationEvidenceFields {
            attempt_id: attempt,
            agr1_digest: [7; 32],
            terminal_spy1_digest: [8; 32],
            final_sau1_digest: [9; 32],
        };
        assert_ne!(attempt, [0; 16]);
        assert_eq!(
            seen.reconciled,
            [
                (attempt, [7; 32], Some(accepted)),
                (attempt, [7; 32], Some(accepted))
            ]
        );
        // The evaluator had its answer and its EOF before each control request.
        assert_eq!(seen.eof_before_control, [true, true]);
        assert!(!seen.reply.is_empty());
        assert!(diagnostics.contains("provider reconcile failed"));
        Ok(())
    }

    #[test]
    fn the_selector_cancels_then_reconciles_after_a_failure_past_agr1() -> TestResult {
        for failure in [
            PostAdmissionProviderFailure::TerminalUnavailable,
            PostAdmissionProviderFailure::EvidenceInvalid,
        ] {
            let (seen, diagnostics) = control_after(Err(ProviderTransportError::AfterAdmission {
                agr1_digest: [91; 32],
                failure,
            }))?;
            // SCQ1, then SRQ1 with no accepted terminal; each is repeated once.
            assert_eq!(
                seen.calls,
                [
                    "cancel",
                    "cancel",
                    "reconcile-unverified",
                    "reconcile-unverified"
                ]
            );
            assert_eq!(seen.eof_before_control, [true; 4]);
            assert!(!seen.reply.is_empty());
            // SCQ1 and SRQ1 name the same attempt and the AGR1 of the failure.
            let attempt = seen.cancelled.first().map(|sent| sent.0).ok_or("no SCQ1")?;
            assert_eq!(seen.cancelled, [(attempt, [91; 32]); 2]);
            assert_eq!(
                seen.reconciled,
                [(attempt, [91; 32], None), (attempt, [91; 32], None)]
            );
            assert!(diagnostics.contains("provider cancel failed"));
            assert!(diagnostics.contains("provider reconcile failed"));
        }
        Ok(())
    }

    #[test]
    fn the_selector_sends_no_control_request_for_a_conflicting_namespace() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let execution = AuthenticatedProviderExecution::from_test_frames(
            fixture.agr1,
            fixture.spr1,
            fixture.spy1,
            fixture.sau1,
            None,
        );
        for result in [
            Ok(AuthenticatedProviderTerminal::Execution(execution)),
            Err(ProviderTransportError::AfterAdmission {
                agr1_digest: [94; 32],
                failure: PostAdmissionProviderFailure::TerminalUnavailable,
            }),
        ] {
            let (seen, diagnostics) = control_with(result, true)?;
            // The provider ran, the evaluator got its conflict reply, and no
            // control request was sent.
            assert_eq!(seen.executed, 1);
            assert!(!seen.reply.is_empty());
            assert!(seen.calls.is_empty());
            assert!(diagnostics.is_empty());
        }
        Ok(())
    }

    #[test]
    fn the_selector_sends_no_control_request_without_an_admitted_attempt() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        for result in [
            Err(ProviderTransportError::BeforeAdmission),
            Ok(AuthenticatedProviderTerminal::Error(fixture.spe1)),
        ] {
            let (seen, diagnostics) = control_after(result)?;
            // The provider was asked, the evaluator got its answer, and no
            // control request followed.
            assert_eq!(seen.executed, 1);
            assert!(!seen.reply.is_empty());
            assert!(seen.calls.is_empty());
            assert!(diagnostics.is_empty());
        }
        Ok(())
    }

    /// Holds its execute, with the AGR1 authenticated, until it is cancelled.
    struct HoldingExecutor {
        granted: Mutex<std::sync::mpsc::Sender<()>>,
        released: Mutex<std::sync::mpsc::Receiver<()>>,
        release: Mutex<std::sync::mpsc::Sender<()>>,
        running: std::sync::atomic::AtomicBool,
        calls: Mutex<Vec<&'static str>>,
    }

    impl ProviderExecutor for HoldingExecutor {
        fn execute(
            &self,
            _admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
            _commitment: &crate::sandbox_provider_protocol::SelectorGrantCommitment,
            _evaluation: &crate::evaluator_protocol::EvaluationRequest,
            _spx1: &[u8],
            _input: &mut dyn ReadSeek,
            _watchdog: Duration,
            admission: &mut dyn ProviderRequestAdmission,
        ) -> Result<AuthenticatedProviderTerminal, ProviderTransportError> {
            admission.begin()?;
            admission.entered();
            admission.granted([61; 32]);
            self.running.store(true, Ordering::SeqCst);
            self.granted
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .send(())
                .ok();
            self.released
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .recv_timeout(Duration::from_secs(10))
                .ok();
            self.running.store(false, Ordering::SeqCst);
            Err(ProviderTransportError::AfterAdmission {
                agr1_digest: [61; 32],
                failure: PostAdmissionProviderFailure::TerminalUnavailable,
            })
        }

        fn cancel(
            &self,
            _admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
            _request: &SandboxCancelRequest,
            _bytes: &[u8],
            _accepted_spy1_digest: Option<[u8; 32]>,
            _timeout: Duration,
        ) -> Result<AuthenticatedCancellation, ProviderControlError> {
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(if self.running.load(Ordering::SeqCst) {
                    "cancel-while-running"
                } else {
                    "cancel"
                });
            self.release
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .send(())
                .ok();
            Err(ProviderControlError::Boundary(
                SelectorBoundaryError::SelectorUnavailable,
            ))
        }

        fn reconcile(
            &self,
            _admitted: &crate::sandbox_provider_protocol::AdmittedSandboxProvider,
            _request: &SandboxReconcileRequest,
            _bytes: &[u8],
            _accepted: Option<&ReconciliationEvidenceFields>,
            _timeout: Duration,
        ) -> Result<AuthenticatedReconciliation, ProviderControlError> {
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push("reconcile");
            Err(ProviderControlError::Boundary(
                SelectorBoundaryError::SelectorUnavailable,
            ))
        }
    }

    #[test]
    fn an_evaluator_that_hangs_up_has_its_running_attempt_cancelled() -> TestResult {
        let (request, admitted, resolved) =
            crate::selector::installation::tests::root_selector_fixture()?;
        let (granted, granted_signal) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        let service = RootSelectorService {
            admission_time: fixture_admission_time,
            admission: SelectorAdmission::for_test(admitted)?,
            transport: HoldingExecutor {
                granted: Mutex::new(granted),
                released: Mutex::new(released),
                release: Mutex::new(release),
                running: std::sync::atomic::AtomicBool::new(false),
                calls: Mutex::new(Vec::new()),
            },
            peer_uid: fs::metadata(".")?.uid(),
            evaluation_namespaces: EvaluationNamespaceBindings::default(),
            recovery_directory: test_recovery_directory()?,
            recovery_owner: fs::metadata(".")?.uid(),
            diagnostics: recovery_pending::stderr_diagnostics(),
        };
        let encoded = encoded_request(&request, resolved.attempt())?;
        let (mut client, server) = UnixStream::pair()?;
        client.write_all(&u32::try_from(encoded.control.len())?.to_be_bytes())?;
        client.write_all(&encoded.control)?;
        client.write_all(&encoded.attempt_stream)?;
        client.shutdown(std::net::Shutdown::Write)?;
        let service_ref = &service;
        thread::scope(|scope| -> TestResult {
            let handler = scope.spawn(move || service_ref.handle_connection(server));
            granted_signal.recv_timeout(Duration::from_secs(10))?;
            // The evaluator closes its end entirely while the attempt runs.
            drop(client);
            handler.join().map_err(|_| "handler panicked")?.ok();
            Ok(())
        })?;
        let calls = service
            .transport
            .calls
            .lock()
            .map_err(|_| "calls poisoned")?
            .clone();
        assert_eq!(calls.first(), Some(&"cancel-while-running"));
        Ok(())
    }

    #[test]
    fn selector_service_closes_unidentified_and_foreign_peer_connections() -> TestResult {
        let (_, admitted, _) = crate::selector::installation::tests::root_selector_fixture()?;
        let provider_directory = tempfile::tempdir()?;
        let provider_path = provider_directory.path().join("provider.sock");
        let _provider_listener = UnixListener::bind(&provider_path)?;
        let owner = fs::metadata(".")?.uid();
        let mut service = RootSelectorService {
            admission_time: fixture_admission_time,
            admission: SelectorAdmission::for_test(admitted)?,
            transport: ProviderTransport::from_path_for_test(&provider_path)?,
            peer_uid: owner ^ 1,
            evaluation_namespaces: EvaluationNamespaceBindings::default(),
            recovery_directory: test_recovery_directory()?,
            recovery_owner: owner,
            diagnostics: recovery_pending::stderr_diagnostics(),
        };

        let (client, server) = UnixStream::pair()?;
        service.handle_connection(server)?;
        drop(client);

        service.peer_uid = owner;
        let (mut client, server) = UnixStream::pair()?;
        client.shutdown(std::net::Shutdown::Write)?;
        service.handle_connection(server)?;
        assert_eq!(
            read_local_error(&mut client)?.code,
            SandboxLocalErrorCode::InvalidSelectorRequest
        );
        Ok(())
    }

    /// The fixture HCP1's ordinal 7, which its SPR1 ordinal 21 copies.
    const FIXTURE_NEGATIVE_PROBE: [u8; 32] = [21; 32];

    #[test]
    fn authenticated_terminal_writers_preserve_result_error_and_output() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let (request, _, resolved) = crate::selector::installation::tests::root_selector_fixture()?;
        let transport_request = SandboxExecuteRequest::from_canonical_cbor(&fixture.spx1)?;
        let decoded = crate::selector_protocol::decoded_request_for_execute_test(
            request,
            resolved.attempt().clone(),
            &transport_request,
        );
        let mut file = tempfile::NamedTempFile::new()?;
        file.write_all(b"output")?;
        let descriptor = output_descriptor(b"output")?;
        // ADR-069 R9 §4.5: an SPR1 whose ordinal 21 is not the admitted
        // HCP1's ordinal 7 is not relayed.
        let mut forged_file = tempfile::NamedTempFile::new()?;
        forged_file.write_all(b"output")?;
        let mut forged = AuthenticatedProviderExecution::from_test_frames(
            fixture.agr1.clone(),
            fixture.spr1.clone(),
            fixture.spy1.clone(),
            fixture.sau1.clone(),
            Some((forged_file, descriptor.clone())),
        );
        let (_, mut forged_writer) = UnixStream::pair()?;
        assert!(write_authenticated_execution(
            &mut forged_writer,
            &decoded,
            &fixture.spx1,
            &mut forged,
            [22; 32],
        )
        .is_err());
        let mut execution = AuthenticatedProviderExecution::from_test_frames(
            fixture.agr1.clone(),
            fixture.spr1.clone(),
            fixture.spy1.clone(),
            fixture.sau1.clone(),
            Some((file, descriptor)),
        );
        let (mut reply_reader, mut reply_writer) = UnixStream::pair()?;
        write_authenticated_execution(
            &mut reply_writer,
            &decoded,
            &fixture.spx1,
            &mut execution,
            FIXTURE_NEGATIVE_PROBE,
        )
        .map_err(|()| "authenticated result composition failed")?;
        reply_writer.shutdown(std::net::Shutdown::Write)?;
        assert!(!read_frame(&mut reply_reader)?.is_empty());
        let mut trailing = Vec::new();
        reply_reader.read_to_end(&mut trailing)?;
        assert_eq!(trailing, b"output");

        let mut short_execution = AuthenticatedProviderExecution::from_test_frames(
            fixture.agr1.clone(),
            fixture.spr1.clone(),
            fixture.spy1.clone(),
            fixture.sau1.clone(),
            Some((
                tempfile::NamedTempFile::new()?,
                output_descriptor(b"output")?,
            )),
        );
        let (_, mut short_writer) = UnixStream::pair()?;
        assert!(write_authenticated_execution(
            &mut short_writer,
            &decoded,
            &fixture.spx1,
            &mut short_execution,
            FIXTURE_NEGATIVE_PROBE,
        )
        .is_err());

        let mut no_output = AuthenticatedProviderExecution::from_test_frames(
            fixture.agr1,
            fixture.spr1,
            fixture.spy1,
            fixture.sau1,
            None,
        );
        let (_, mut no_output_writer) = UnixStream::pair()?;
        assert!(write_authenticated_execution(
            &mut no_output_writer,
            &decoded,
            &fixture.spx1,
            &mut no_output,
            FIXTURE_NEGATIVE_PROBE,
        )
        .is_err());

        let (mut root, _) = UnixStream::pair()?;
        assert!(
            write_authenticated_error(&mut root, &decoded, &fixture.spx1, b"unsigned error")
                .is_err()
        );
        let (mut root, mut client) = UnixStream::pair()?;
        write_authenticated_error(&mut root, &decoded, &fixture.spx1, &fixture.spe1)?;
        let mut prefix = [0; 4];
        client.read_exact(&mut prefix)?;
        let mut control = vec![0; usize::try_from(u32::from_be_bytes(prefix))?];
        client.read_exact(&mut control)?;
        assert!(!control.is_empty());
        Ok(())
    }

    #[test]
    fn provider_terminal_writes_authenticated_execution_and_error() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let (request, _, resolved) = crate::selector::installation::tests::root_selector_fixture()?;
        let transport_request = SandboxExecuteRequest::from_canonical_cbor(&fixture.spx1)?;
        let decoded = crate::selector_protocol::decoded_request_for_execute_test(
            request,
            resolved.attempt().clone(),
            &transport_request,
        );
        let mut staged = tempfile::NamedTempFile::new()?;
        staged.write_all(b"output")?;
        let complete = AuthenticatedProviderExecution::from_test_frames(
            fixture.agr1,
            fixture.spr1,
            fixture.spy1,
            fixture.sau1,
            Some((staged, output_descriptor(b"output")?)),
        );
        let (mut reply_reader, mut reply_writer) = UnixStream::pair()?;
        write_provider_terminal(
            &mut reply_writer,
            &decoded,
            &fixture.spx1,
            AuthenticatedProviderTerminal::Execution(complete),
            false,
            FIXTURE_NEGATIVE_PROBE,
        )?;
        let mut length = [0; 4];
        reply_reader.read_exact(&mut length)?;
        assert_ne!(u32::from_be_bytes(length), 0);

        let (mut reply_reader, mut reply_writer) = UnixStream::pair()?;
        write_provider_terminal(
            &mut reply_writer,
            &decoded,
            &fixture.spx1,
            AuthenticatedProviderTerminal::Error(fixture.spe1),
            false,
            FIXTURE_NEGATIVE_PROBE,
        )?;
        reply_reader.read_exact(&mut length)?;
        assert_ne!(u32::from_be_bytes(length), 0);
        Ok(())
    }

    #[test]
    fn namespace_conflict_requires_the_authenticated_provider_rejection() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let required_error = fixture.request_identity_conflict_for(&fixture.spx1)?;
        let (request, _, resolved) = crate::selector::installation::tests::root_selector_fixture()?;
        let transport_request = SandboxExecuteRequest::from_canonical_cbor(&fixture.spx1)?;
        let decoded = crate::selector_protocol::decoded_request_for_execute_test(
            request,
            resolved.attempt().clone(),
            &transport_request,
        );

        let (mut reply_reader, mut reply_writer) = UnixStream::pair()?;
        write_provider_terminal(
            &mut reply_writer,
            &decoded,
            &fixture.spx1,
            AuthenticatedProviderTerminal::Error(required_error),
            true,
            FIXTURE_NEGATIVE_PROBE,
        )?;
        let mut length = [0; 4];
        reply_reader.read_exact(&mut length)?;
        assert_ne!(u32::from_be_bytes(length), 0);

        let (mut reply_reader, mut reply_writer) = UnixStream::pair()?;
        write_provider_terminal(
            &mut reply_writer,
            &decoded,
            &fixture.spx1,
            AuthenticatedProviderTerminal::Error(fixture.spe1),
            true,
            FIXTURE_NEGATIVE_PROBE,
        )?;
        assert_eq!(
            read_local_error(&mut reply_reader)?.code,
            SandboxLocalErrorCode::ProviderEvidenceInvalid
        );

        let unexpected_execution = AuthenticatedProviderExecution::from_test_frames(
            fixture.agr1,
            fixture.spr1,
            fixture.spy1,
            fixture.sau1,
            None,
        );
        let (mut reply_reader, mut reply_writer) = UnixStream::pair()?;
        write_provider_terminal(
            &mut reply_writer,
            &decoded,
            &fixture.spx1,
            AuthenticatedProviderTerminal::Execution(unexpected_execution),
            true,
            FIXTURE_NEGATIVE_PROBE,
        )?;
        let local = read_local_error(&mut reply_reader)?;
        assert_eq!(local.phase, SandboxLocalErrorPhase::AfterAdmission);
        assert_eq!(local.code, SandboxLocalErrorCode::ProviderEvidenceInvalid);
        Ok(())
    }

    #[test]
    fn local_error_writers_preserve_each_failure_phase() -> TestResult {
        let (request, _, resolved) = crate::selector::installation::tests::root_selector_fixture()?;
        let encoded = encoded_request(&request, resolved.attempt())?;
        let decoded = decode_request(&encoded.control, &encoded.attempt_stream)
            .map_err(|error| format!("selector request decode failed: {error:?}"))?;

        assert_written_error(
            write_unidentified_request_error,
            SandboxLocalErrorCode::InvalidSelectorRequest,
        )?;
        assert_written_error(
            |stream| write_policy_error(stream, &decoded),
            SandboxLocalErrorCode::PolicyUnavailable,
        )?;
        assert_written_error(
            |stream| write_authority_mismatch(stream, &decoded),
            SandboxLocalErrorCode::RequestAuthorityMismatch,
        )?;
        assert_written_error(
            |stream| write_provider_unavailable(stream, &decoded),
            SandboxLocalErrorCode::ProviderUnavailable,
        )?;
        for (failure, code) in [
            (
                PostAdmissionProviderFailure::TerminalUnavailable,
                SandboxLocalErrorCode::ProviderTerminalUnavailable,
            ),
            (
                PostAdmissionProviderFailure::EvidenceInvalid,
                SandboxLocalErrorCode::ProviderEvidenceInvalid,
            ),
        ] {
            assert_written_error(
                |stream| write_post_admission_provider_failure(stream, &decoded, [91; 32], failure),
                code,
            )?;
        }
        Ok(())
    }

    #[test]
    fn selector_request_reader_rejects_invalid_frame_boundaries() -> TestResult {
        for prefix in [0_u32, CONTROL_LIMIT + 1] {
            let (mut client, mut server) = UnixStream::pair()?;
            client.write_all(&prefix.to_be_bytes())?;
            client.shutdown(std::net::Shutdown::Write)?;
            assert!(read_selector_request(&mut server).is_err());
        }
        let (mut client, mut server) = UnixStream::pair()?;
        client.write_all(&4_u32.to_be_bytes())?;
        client.write_all(&[1, 2])?;
        client.shutdown(std::net::Shutdown::Write)?;
        assert!(read_selector_request(&mut server).is_err());

        let (mut client, mut server) = UnixStream::pair()?;
        client.write_all(&1_u32.to_be_bytes())?;
        client.write_all(&[0xff])?;
        client.shutdown(std::net::Shutdown::Write)?;
        assert!(read_selector_request(&mut server).is_err());

        let (request, _, resolved) = crate::selector::installation::tests::root_selector_fixture()?;
        let encoded = encoded_request(&request, resolved.attempt())?;
        let mut framed = u32::try_from(encoded.control.len())?.to_be_bytes().to_vec();
        framed.extend_from_slice(&encoded.control);
        let mut failing_input = std::io::Cursor::new(framed).chain(FailingReader);
        assert!(read_selector_request(&mut failing_input).is_err());
        Ok(())
    }

    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("injected input read failure"))
        }
    }

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("injected input write failure"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    struct NthFailWriter {
        writes: usize,
        fail_at: usize,
    }

    impl Write for NthFailWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.writes += 1;
            if self.writes == self.fail_at {
                Err(std::io::Error::other("injected reply write failure"))
            } else {
                Ok(bytes.len())
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn selector_input_staging_covers_success_and_io_failures() {
        assert!(stage_selector_input(&mut FailingReader, &mut Vec::new()).is_err());
        assert!(
            stage_selector_input(&mut std::io::Cursor::new(b"input"), &mut FailingWriter,).is_err()
        );
        let mut staged = Vec::new();
        assert_eq!(
            stage_selector_input(&mut std::io::Cursor::new(b"input"), &mut staged)
                .map(|(length, _)| length),
            Ok(5)
        );
        assert_eq!(staged, b"input");
    }

    #[test]
    fn reply_writers_close_each_output_boundary() {
        let reply = EncodedSelectorReply {
            control: b"control".to_vec(),
            trailing: b"trailing".to_vec(),
        };
        for fail_at in 1..=3 {
            let mut writer = NthFailWriter { writes: 0, fail_at };
            assert_eq!(
                write_reply(&mut writer, &reply),
                Err(SelectorBoundaryError::Io)
            );
        }
        for fail_at in 1..=3 {
            let mut writer = NthFailWriter { writes: 0, fail_at };
            assert_eq!(
                write_reply_with_trailing(
                    &mut writer,
                    &reply,
                    &mut std::io::Cursor::new(b"output"),
                    6,
                ),
                Err(SelectorBoundaryError::Io)
            );
        }

        let mut exact = Vec::new();
        assert_eq!(
            write_reply_with_trailing(&mut exact, &reply, &mut std::io::Cursor::new(b"output"), 6,),
            Ok(())
        );
        assert_eq!(&exact[4 + reply.control.len()..], b"output");
        assert_eq!(
            write_reply_with_trailing(
                &mut Vec::new(),
                &reply,
                &mut std::io::Cursor::new(b"short"),
                6,
            ),
            Err(SelectorBoundaryError::ArtifactInvalid)
        );
        assert_eq!(
            write_reply_with_trailing(
                &mut Vec::new(),
                &reply,
                &mut std::io::Cursor::new(b"output"),
                5,
            ),
            Err(SelectorBoundaryError::ArtifactInvalid)
        );

        let oversized = EncodedSelectorReply {
            control: vec![0; CONTROL_LIMIT_BYTES + 1],
            trailing: Vec::new(),
        };
        assert_eq!(
            write_reply(&mut Vec::new(), &oversized),
            Err(SelectorBoundaryError::ArtifactInvalid)
        );
        assert_eq!(
            write_reply_with_trailing(&mut Vec::new(), &oversized, &mut std::io::empty(), 0,),
            Err(SelectorBoundaryError::ArtifactInvalid)
        );
    }

    #[test]
    fn peer_identity_uses_the_explicit_service_owner() -> TestResult {
        let (peer, _) = UnixStream::pair()?;
        let owner = fs::metadata(".")?.uid();
        assert!(root_peer(&peer, owner));
        assert!(!root_peer(&peer, owner ^ 1));
        Ok(())
    }

    fn encoded_request(
        request: &crate::evaluator_protocol::EvaluationRequest,
        attempt: &crate::evaluator::CaseAttempt,
    ) -> TestResult<crate::selector_protocol::EncodedSelectorRequest> {
        let request_bytes = request.to_canonical_cbor()?;
        crate::selector_protocol::encode_request(request, &request_bytes, attempt, 0)
            .map_err(|error| format!("selector request encode failed: {error:?}").into())
    }

    fn refresh_request_digest(
        request: &mut crate::evaluator_protocol::EvaluationRequest,
    ) -> TestResult {
        request.output_capability.capability_digest =
            request.expected_output_capability_digest()?;
        request.request_digest = request.digest()?;
        Ok(())
    }

    fn assert_service_error<T: ProviderExecutor>(
        service: &RootSelectorService<T>,
        request: &crate::evaluator_protocol::EvaluationRequest,
        attempt: &crate::evaluator::CaseAttempt,
        expected: SandboxLocalErrorCode,
    ) -> TestResult {
        let encoded = encoded_request(request, attempt)?;
        let (mut client, server) = UnixStream::pair()?;
        let control_length = u32::try_from(encoded.control.len())?;
        client.write_all(&control_length.to_be_bytes())?;
        client.write_all(&encoded.control)?;
        client.write_all(&encoded.attempt_stream)?;
        client.shutdown(std::net::Shutdown::Write)?;
        service.handle_connection(server)?;
        let error = read_local_error(&mut client)?;
        assert_eq!(error.code, expected);
        if expected == SandboxLocalErrorCode::PolicyUnavailable {
            assert_eq!(error.request_id, Some(encoded.provider_request_id));
            assert_eq!(error.attempt_id, Some(encoded.attempt_id));
        }
        Ok(())
    }

    fn assert_written_error(
        write: impl FnOnce(&mut UnixStream) -> Result<(), SelectorBoundaryError>,
        expected: SandboxLocalErrorCode,
    ) -> TestResult {
        let (mut root, mut client) = UnixStream::pair()?;
        write(&mut root)?;
        let error = read_local_error(&mut client)?;
        assert_eq!(error.code, expected);
        if expected == SandboxLocalErrorCode::PolicyUnavailable {
            assert!(error.request_id.is_some());
            assert!(error.attempt_id.is_some());
        }
        Ok(())
    }

    fn read_local_error(stream: &mut UnixStream) -> TestResult<SandboxLocalError> {
        let mut prefix = [0_u8; 4];
        stream.read_exact(&mut prefix)?;
        let length = usize::try_from(u32::from_be_bytes(prefix))?;
        let mut control = vec![0_u8; length];
        stream.read_exact(&mut control)?;
        SandboxLocalError::from_canonical_cbor(&control).map_err(Into::into)
    }
}
