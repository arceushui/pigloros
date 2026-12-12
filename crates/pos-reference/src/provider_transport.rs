//! Bounded root-to-provider transport for the SIC1-selected endpoints.
//!
//! The selector passes exact, already-constructed SPX1 bytes and input bytes.
//! This module never accepts caller-owned endpoint, image, launch-policy, or
//! authority material. It reconnects at most once for the same SPX1 after an
//! incomplete connection and releases output only after full provider evidence
//! authentication.

use std::fs::Metadata;
use std::io::{Read, Seek, SeekFrom, Write};
use std::num::NonZeroU64;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ciborium::value::Value;
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::net::sockopt::{socket_error, socket_peercred};
use rustix::net::{connect, socket_with, AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

use crate::control_framing::{self, ControlFrameError};
use crate::sandbox_provider_protocol::{
    AdmittedSandboxProvider, AuthenticatedSandboxProviderResult, PayloadDescriptor,
    PayloadDirection, PayloadStreamValidator, ReconciliationEvidenceFields, SandboxAdmissionError,
    SandboxExecuteRequest, SandboxPayloadChunk, SandboxProviderErrorCode, SelectorGrantCommitment,
};
use crate::selector::installation::authority::{
    AdmittedSelectorProvider, AuthenticatedSelectorBootstrap, CommittedInstallationUpdate,
};
use crate::selector::installation::open_directory_chain;
use crate::selector::SelectorBoundaryError;

mod control;
#[cfg(feature = "test-support")]
pub mod guest;

const CONTROL_LIMIT: usize = 16 * 1024 * 1024;
const CHUNK_BYTES: usize = 1024 * 1024;
const MAX_AUDIT_RECORDS: usize = 256;
const MAX_AUDIT_BYTES: usize = CONTROL_LIMIT;
const ROOT_UID: u32 = 0;

/// The closed class of an authenticated SPE1 answering SCQ1 or SRQ1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProviderControlRefusal {
    /// SPE1 `11`: the provider's response was still pending.
    Pending11,
    /// SPE1 `12`: the control pool or the attempt's request ledger is full.
    Busy12,
    /// SPE1 `14`: the attempt cannot be proved clean now.
    CleanupFailed14,
    /// SPE1 `15`: the attempt and grant pair is unknown.
    UnknownAttempt15,
    /// SPE1 `16`: the request ID was reused with other bytes.
    RequestIdReuse16,
    /// Any other authenticated code.
    Other,
}

impl ProviderControlRefusal {
    /// Whether the same attempt may be asked again with a new request ID.
    pub(crate) const fn is_retryable(self) -> bool {
        matches!(self, Self::Pending11 | Self::Busy12 | Self::CleanupFailed14)
    }

    const fn from_code(code: SandboxProviderErrorCode) -> Self {
        match code {
            SandboxProviderErrorCode::SandboxUnavailable => Self::Pending11,
            SandboxProviderErrorCode::AdmissionBusy => Self::Busy12,
            SandboxProviderErrorCode::CleanupFailed => Self::CleanupFailed14,
            SandboxProviderErrorCode::UnknownAttempt => Self::UnknownAttempt15,
            SandboxProviderErrorCode::RequestIdentityConflict => Self::RequestIdReuse16,
            _ => Self::Other,
        }
    }
}

/// Why one cancel or reconcile exchange yielded no authenticated success.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub(crate) enum ProviderControlError {
    /// The provider could not be reached or framed an answer incorrectly.
    #[error("provider control exchange failed: {0}")]
    Boundary(SelectorBoundaryError),
    /// The provider answered with an authenticated SPE1.
    #[error("provider refused the control request: {0:?}")]
    Refused(ProviderControlRefusal),
    /// The answer failed authentication or contradicted the selector.
    #[error("provider control answer was rejected: {0}")]
    Evidence(SandboxAdmissionError),
}

impl From<SelectorBoundaryError> for ProviderControlError {
    fn from(error: SelectorBoundaryError) -> Self {
        Self::Boundary(error)
    }
}

impl From<SandboxAdmissionError> for ProviderControlError {
    fn from(error: SandboxAdmissionError) -> Self {
        Self::Evidence(error)
    }
}

/// Rewindable staged payload used across authenticated provider retries.
pub(crate) trait ReadSeek: Read + Seek {}

impl<T: Read + Seek> ReadSeek for T {}

fn artifact_invalid<T>(_: T) -> SelectorBoundaryError {
    SelectorBoundaryError::ArtifactInvalid
}

fn selector_unavailable<T>(_: T) -> SelectorBoundaryError {
    SelectorBoundaryError::SelectorUnavailable
}

fn io_error<T>(_: T) -> SelectorBoundaryError {
    SelectorBoundaryError::Io
}

fn transport_before_admission<T>(_: T) -> ProviderTransportError {
    ProviderTransportError::BeforeAdmission
}

fn receive_invalid<T>(_: T) -> ReceiveFailure {
    ReceiveFailure::Invalid
}

fn receive_incomplete<T>(_: T) -> ReceiveFailure {
    ReceiveFailure::Incomplete
}

fn invalid_errno<T>(_: T) -> rustix::io::Errno {
    rustix::io::Errno::INVAL
}

/// Root-owned transport bound to the SIC1-selected execute and control endpoints.
#[derive(Debug)]
pub(crate) struct ProviderTransport {
    execute_endpoint: SelectedProviderEndpoint,
    control_endpoint: SelectedProviderEndpoint,
    admitted_process: Mutex<Option<ProviderProcessIdentity>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProviderProcessIdentity {
    pid: u64,
    start_time_ticks: u64,
}

struct ConnectedProviderStream {
    stream: UnixStream,
    process: ProviderProcessIdentity,
}

/// One durably completed live update.
pub(crate) struct CompletedLiveUpdate {
    /// The successor bootstrap, now the installed authority.
    pub(crate) successor: AuthenticatedSelectorBootstrap,
    /// The exact RCA1 bytes for the administrator.
    pub(crate) acknowledgement: Vec<u8>,
    /// The cancelled-attempt set the authenticated RCA1 echoes.
    pub(crate) cancelled_attempt_ids: Vec<[u8; 16]>,
}

struct ConnectedInstallationUpdate {
    committed: CommittedInstallationUpdate,
    context_bytes: Vec<u8>,
    connected: ConnectedProviderStream,
}

/// Complete provider evidence authenticated against an admitted selector provider.
#[derive(Debug)]
pub(crate) struct AuthenticatedProviderExecution {
    frames: Box<AuthenticatedProviderFrames>,
    agr1_digest: [u8; 32],
    /// The self-digest of the authenticated terminal SPY1.
    spy1_digest: [u8; 32],
    /// The self-digest of the last SAU1 of the authenticated chain.
    final_sau1_digest: [u8; 32],
    output: Option<StagedProviderOutput>,
}

/// One selected-provider terminal authenticated against the exact SPX1 request.
#[derive(Debug)]
pub(crate) enum AuthenticatedProviderTerminal {
    /// AGR1, SPR1, SPY1, and SAU1 complete provider evidence.
    Execution(AuthenticatedProviderExecution),
    /// Exact selected-runtime-signed SPE1 bytes bound to the submitted SPX1.
    Error(Vec<u8>),
}

/// Closed outcome when the selected provider cannot yield one terminal reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProviderTransportError {
    /// No AGR1 was authenticated, so the root retains its pre-admission error shape.
    BeforeAdmission,
    /// An authenticated AGR1 forbids fallback and identifies the phase-two failure.
    AfterAdmission {
        agr1_digest: [u8; 32],
        failure: PostAdmissionProviderFailure,
    },
}

/// Exact failure class after AGR1 authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PostAdmissionProviderFailure {
    /// Both the original stream and the sole recovery stream ended incomplete.
    TerminalUnavailable,
    /// A post-admission frame or evidence relationship was invalid.
    EvidenceInvalid,
}

#[derive(Debug)]
struct RetainedGrant {
    bytes: Vec<u8>,
    digest: [u8; 32],
}

struct ProviderRequestProgress<'a> {
    retained_grant: &'a mut Option<RetainedGrant>,
    admission: &'a mut dyn ProviderRequestAdmission,
}

/// Admission fence applied independently to every outbound provider request.
pub(crate) trait ProviderRequestAdmission {
    /// Acquire permission immediately before opening an execute connection.
    fn begin(&mut self) -> Result<(), ProviderTransportError>;

    /// Release the pre-entry fence after request bytes and write EOF are sent.
    fn entered(&mut self);

    /// The transport authenticated the AGR1 of this attempt.
    fn granted(&mut self, _agr1_digest: [u8; 32]) {}
}

#[cfg(any(test, feature = "test-support"))]
struct UnfencedProviderRequest;

#[cfg(any(test, feature = "test-support"))]
impl ProviderRequestAdmission for UnfencedProviderRequest {
    fn begin(&mut self) -> Result<(), ProviderTransportError> {
        Ok(())
    }

    fn entered(&mut self) {}
}

impl AuthenticatedProviderExecution {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn from_test_frames(
        grant_frame: Vec<u8>,
        receipt_frame: Vec<u8>,
        result_frame: Vec<u8>,
        audit_frames: Vec<Vec<u8>>,
        output: Option<(tempfile::NamedTempFile, PayloadDescriptor)>,
    ) -> Self {
        Self {
            frames: Box::new(AuthenticatedProviderFrames::new(
                grant_frame,
                receipt_frame,
                result_frame,
                audit_frames,
            )),
            agr1_digest: [7; 32],
            spy1_digest: [8; 32],
            final_sau1_digest: [9; 32],
            output: output.map(|(file, descriptor)| StagedProviderOutput::new(file, descriptor)),
        }
    }

    /// Returns the digest of the authenticated AGR1 frame retained by root.
    #[must_use]
    pub(crate) const fn agr1_digest(&self) -> [u8; 32] {
        self.agr1_digest
    }

    /// The digests the selector recomputes the reconciliation tuple from
    /// (ADR-069 R15 §3.5): this grant, the terminal SPY1 and the last SAU1.
    /// All three were captured when their records were authenticated.
    #[must_use]
    pub(crate) const fn accepted_evidence(
        &self,
        attempt_id: [u8; 16],
    ) -> ReconciliationEvidenceFields {
        ReconciliationEvidenceFields {
            attempt_id,
            agr1_digest: self.agr1_digest,
            terminal_spy1_digest: self.spy1_digest,
            final_sau1_digest: self.final_sau1_digest,
        }
    }

    /// Returns the exact authenticated AGR1 frame bytes for root SLY1 composition.
    #[must_use]
    pub(crate) fn agr1_bytes(&self) -> &[u8] {
        self.frames.agr1()
    }

    /// Returns the exact authenticated SPR1 frame bytes for root SLY1 composition.
    #[must_use]
    pub(crate) fn spr1_bytes(&self) -> &[u8] {
        self.frames.spr1()
    }

    /// Returns the exact authenticated terminal SPY1 frame bytes for root SLY1 composition.
    #[must_use]
    pub(crate) fn spy1_bytes(&self) -> &[u8] {
        self.frames.spy1()
    }

    /// Returns exact authenticated SAU1 frame bytes in received order for root SLY1 composition.
    #[must_use]
    pub(crate) fn sau1_frames(&self) -> &[Vec<u8>] {
        self.frames.sau1()
    }

    /// Gives root composition the verified output descriptor and a stream of its staged bytes.
    ///
    /// The descriptor and stream are borrowed from the same authenticated staging object, so a
    /// root SLY1 encoder cannot receive an unbound output stream. No staged file handle escapes.
    ///
    /// # Errors
    /// Returns a closed I/O failure when staging cannot be rewound or read, or when `compose`
    /// rejects the descriptor or output stream.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_verified_output<T>(
        &mut self,
        compose: impl FnOnce(&PayloadDescriptor, &mut dyn Read) -> Result<T, SelectorBoundaryError>,
    ) -> Result<Option<T>, SelectorBoundaryError> {
        self.output
            .as_mut()
            .map(|output| output.with_reader(compose))
            .transpose()
    }

    /// Gives root composition authenticated evidence and its verified output stream together.
    ///
    /// # Errors
    /// Returns a closed I/O failure when staging cannot be rewound or `compose` rejects the
    /// authenticated evidence or output stream.
    pub(crate) fn with_verified_reply_output<T>(
        &mut self,
        compose: impl FnOnce(
            &[u8],
            &[u8],
            &[u8],
            &[Vec<u8>],
            &PayloadDescriptor,
            &mut dyn Read,
        ) -> Result<T, SelectorBoundaryError>,
    ) -> Result<Option<T>, SelectorBoundaryError> {
        let frames = &self.frames;
        self.output
            .as_mut()
            .map(|output| {
                output.with_reader(|descriptor, reader| {
                    compose(
                        frames.spy1(),
                        frames.agr1(),
                        frames.spr1(),
                        frames.sau1(),
                        descriptor,
                        reader,
                    )
                })
            })
            .transpose()
    }
}

/// Exact provider evidence frames retained only after their semantic authentication succeeds.
#[derive(Debug)]
struct AuthenticatedProviderFrames {
    agr1: Vec<u8>,
    spr1: Vec<u8>,
    spy1: Vec<u8>,
    sau1: Vec<Vec<u8>>,
}

impl AuthenticatedProviderFrames {
    const fn new(
        grant: Vec<u8>,
        receipt: Vec<u8>,
        result: Vec<u8>,
        audit_records: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            agr1: grant,
            spr1: receipt,
            spy1: result,
            sau1: audit_records,
        }
    }

    fn agr1(&self) -> &[u8] {
        &self.agr1
    }

    fn spr1(&self) -> &[u8] {
        &self.spr1
    }

    fn spy1(&self) -> &[u8] {
        &self.spy1
    }

    fn sau1(&self) -> &[Vec<u8>] {
        &self.sau1
    }
}

/// Root-owned staged provider output that cannot be read before authentication.
#[derive(Debug)]
struct StagedProviderOutput {
    file: tempfile::NamedTempFile,
    descriptor: PayloadDescriptor,
}

impl StagedProviderOutput {
    const fn new(file: tempfile::NamedTempFile, descriptor: PayloadDescriptor) -> Self {
        Self { file, descriptor }
    }

    /// Provides the authenticated descriptor and exact staged bytes together.
    ///
    /// # Errors
    /// Returns a closed I/O failure if staging cannot be rewound or read, or if `compose` fails.
    fn with_reader<T>(
        &mut self,
        compose: impl FnOnce(&PayloadDescriptor, &mut dyn Read) -> Result<T, SelectorBoundaryError>,
    ) -> Result<T, SelectorBoundaryError> {
        let file = self.file.as_file_mut();
        file.seek(SeekFrom::Start(0))
            .map_err(io_error)
            .and_then(|_| compose(&self.descriptor, file))
    }
}

#[derive(Clone, Debug)]
struct SelectedProviderEndpoint {
    path: PathBuf,
    device: u64,
    inode: u64,
    owner: u32,
}

impl SelectedProviderEndpoint {
    fn from_admitted(
        admitted: &AdmittedSelectorProvider,
    ) -> Result<(Self, Self), SelectorBoundaryError> {
        let (execute, control) = admitted.selected_provider_sockets();
        Self::from_paths_with_validation(execute, control, ROOT_UID, require_root_owned_endpoint)
    }

    fn from_paths_with_validation<'a>(
        execute: &'a Path,
        control: &'a Path,
        owner: u32,
        validate: impl Fn(&'a Path) -> Result<&'a Path, SelectorBoundaryError>,
    ) -> Result<(Self, Self), SelectorBoundaryError> {
        let execute = validate(execute)?;
        let control = validate(control)?;
        Self::from_paths(execute, control, owner)
    }

    fn from_paths(
        execute: &Path,
        control: &Path,
        owner: u32,
    ) -> Result<(Self, Self), SelectorBoundaryError> {
        let execute = Self::from_validated_path(execute, owner)?;
        let control = Self::from_validated_path(control, owner)?;
        Ok((execute, control))
    }

    fn from_validated_path(path: &Path, owner: u32) -> Result<Self, SelectorBoundaryError> {
        endpoint_metadata(path, None, owner)
            .map(|metadata| Self::from_identity(path, &metadata, owner))
    }

    fn from_identity(path: &Path, metadata: &Metadata, owner: u32) -> Self {
        Self {
            path: path.to_path_buf(),
            device: metadata.dev(),
            inode: metadata.ino(),
            owner,
        }
    }

    fn connect(&self, timeout: Duration) -> Result<ConnectedProviderStream, SelectorBoundaryError> {
        endpoint_metadata(&self.path, Some((self.device, self.inode)), self.owner)
            .and_then(|before| {
                SocketAddrUnix::new(&self.path)
                    .map_err(artifact_invalid)
                    .map(|address| (before, address))
            })
            .and_then(|(before, address)| {
                socket_with(
                    AddressFamily::UNIX,
                    SocketType::STREAM,
                    SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                    None,
                )
                .map_err(selector_unavailable)
                .map(|descriptor| (before, address, descriptor))
            })
            .and_then(|(before, address, descriptor)| {
                complete_nonblocking_connect(connect(&descriptor, &address), &descriptor, timeout)
                    .map_err(selector_unavailable)
                    .map(|()| (before, descriptor))
            })
            .and_then(|(before, descriptor)| {
                let stream = UnixStream::from(descriptor);
                stream
                    .set_nonblocking(false)
                    .map_err(selector_unavailable)
                    .map(|()| (before, stream))
            })
            .and_then(|(before, stream)| {
                endpoint_metadata(&self.path, Some((self.device, self.inode)), self.owner)
                    .map(|after| (before, stream, after))
            })
            .and_then(|(before, stream, after)| {
                socket_peercred(stream.as_fd())
                    .map_err(artifact_invalid)
                    .map(|peer| (before, stream, after, peer))
            })
            .and_then(|(before, stream, after, peer)| {
                validate_connected_endpoint(
                    (before.dev(), before.ino()),
                    (after.dev(), after.ino()),
                    peer.uid.as_raw(),
                    self.owner,
                )
                .and_then(|()| {
                    provider_process_identity(peer.pid)
                        .map(|process| ConnectedProviderStream { stream, process })
                })
            })
    }
}

/// The `/proc/<pid>/stat` start-time ticks of one live process.
pub(crate) fn process_start_time_ticks(pid: NonZeroU64) -> Result<u64, SelectorBoundaryError> {
    i32::try_from(pid.get())
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or(SelectorBoundaryError::ArtifactInvalid)
        .and_then(provider_process_identity)
        .map(|identity| identity.start_time_ticks)
}

fn provider_process_identity(
    pid: rustix::process::Pid,
) -> Result<ProviderProcessIdentity, SelectorBoundaryError> {
    let raw_pid = pid.as_raw_nonzero().get();
    std::fs::read_to_string(format!("/proc/{raw_pid}/stat"))
        .map_err(artifact_invalid)
        .and_then(|stat| parse_provider_process_identity(raw_pid, &stat))
}

fn parse_provider_process_identity(
    raw_pid: i32,
    stat: &str,
) -> Result<ProviderProcessIdentity, SelectorBoundaryError> {
    u64::try_from(raw_pid)
        .map_err(artifact_invalid)
        .and_then(|pid| {
            stat.rsplit_once(") ")
                .map(|(_, fields)| fields)
                .ok_or(SelectorBoundaryError::ArtifactInvalid)
                .map(|fields| (pid, fields))
        })
        .and_then(|(pid, fields)| {
            fields
                .split_ascii_whitespace()
                .nth(19)
                .ok_or(SelectorBoundaryError::ArtifactInvalid)
                .map(|start_time| (pid, start_time))
        })
        .and_then(|(pid, start_time)| {
            start_time
                .parse()
                .map_err(artifact_invalid)
                .map(|start_time_ticks| ProviderProcessIdentity {
                    pid,
                    start_time_ticks,
                })
        })
}

fn require_root_owned_endpoint(path: &Path) -> Result<&Path, SelectorBoundaryError> {
    root_owned_ancestors(path)
        .then_some(path)
        .ok_or(SelectorBoundaryError::ArtifactInvalid)
}

const fn provider_transport(
    execute_endpoint: SelectedProviderEndpoint,
    control_endpoint: SelectedProviderEndpoint,
) -> ProviderTransport {
    ProviderTransport {
        execute_endpoint,
        control_endpoint,
        admitted_process: Mutex::new(None),
    }
}

fn connect_before_deadline(
    endpoint: &SelectedProviderEndpoint,
    deadline: &Deadline,
) -> Result<ConnectedProviderStream, SelectorBoundaryError> {
    deadline
        .remaining()
        .map_err(selector_unavailable)
        .and_then(|remaining| endpoint.connect(remaining))
}

fn complete_nonblocking_connect(
    result: rustix::io::Result<()>,
    descriptor: &impl AsFd,
    timeout: Duration,
) -> rustix::io::Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::INPROGRESS) => wait_for_connection(descriptor, timeout),
        Err(error) => Err(error),
    }
}

impl ProviderTransport {
    /// Retain the SIC1-selected execute and control endpoints after validation.
    ///
    /// # Errors
    /// Returns a closed error when either admitted endpoint is absent, replaced,
    /// insecure, or outside a root-owned descriptor chain.
    fn from_admitted(admitted: &AdmittedSelectorProvider) -> Result<Self, SelectorBoundaryError> {
        Self::from_selected_endpoints(SelectedProviderEndpoint::from_admitted(admitted))
    }

    fn from_selected_endpoints(
        endpoints: Result<
            (SelectedProviderEndpoint, SelectedProviderEndpoint),
            SelectorBoundaryError,
        >,
    ) -> Result<Self, SelectorBoundaryError> {
        let (execute, control) = endpoints?;
        Ok(provider_transport(execute, control))
    }

    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn from_path_for_test(path: &Path) -> Result<Self, SelectorBoundaryError> {
        std::fs::symlink_metadata(path)
            .map_err(io_error)
            .and_then(|metadata| {
                let endpoint =
                    SelectedProviderEndpoint::from_identity(path, &metadata, metadata.uid());
                provider_process_identity(rustix::process::getpid()).map(|process| Self {
                    execute_endpoint: endpoint.clone(),
                    control_endpoint: endpoint,
                    admitted_process: Mutex::new(Some(process)),
                })
            })
    }

    fn bind_admitted_process(
        &self,
        observed: ProviderProcessIdentity,
    ) -> Result<(), SelectorBoundaryError> {
        self.admitted_process
            .lock()
            .map_err(selector_unavailable)
            .and_then(|mut admitted| {
                let result = match *admitted {
                    None => {
                        *admitted = Some(observed);
                        Ok(())
                    }
                    Some(expected) if expected == observed => Ok(()),
                    Some(_) => Err(SelectorBoundaryError::ArtifactInvalid),
                };
                drop(admitted);
                result
            })
    }

    fn require_admitted_process(
        &self,
        observed: ProviderProcessIdentity,
    ) -> Result<(), SelectorBoundaryError> {
        self.admitted_process
            .lock()
            .map_err(selector_unavailable)
            .and_then(|admitted| {
                (*admitted)
                    .filter(|expected| *expected == observed)
                    .map(|_| ())
                    .ok_or(SelectorBoundaryError::ArtifactInvalid)
            })
    }

    /// Retain the SIC1-selected endpoints of the runtime the selector started.
    ///
    /// Every later connection must come from that runtime's main process: its
    /// `SO_PEERCRED` PID and `/proc` start ticks must equal the started unit's
    /// observed `MainPID` and start ticks (ADR-069 R11 §5.0 step 8).
    ///
    /// # Errors
    /// Returns a closed error when either admitted endpoint is absent, replaced,
    /// insecure, or outside a root-owned descriptor chain.
    pub(crate) fn for_started_runtime(
        admitted: &AdmittedSelectorProvider,
        main_pid: u64,
        main_start_time_ticks: u64,
    ) -> Result<Self, SelectorBoundaryError> {
        Self::from_admitted(admitted)
            .map(|transport| transport.expecting(main_pid, main_start_time_ticks))
    }

    /// The same endpoints, answering only for the given main process.
    fn expecting(self, main_pid: u64, main_start_time_ticks: u64) -> Self {
        Self {
            admitted_process: Mutex::new(Some(ProviderProcessIdentity {
                pid: main_pid,
                start_time_ticks: main_start_time_ticks,
            })),
            ..self
        }
    }

    /// Prove that the selected provider has activated the exact admitted policy.
    ///
    /// The runtime-signed SDY1 binds the active APT1, whose authenticated fields
    /// in turn bind the current RVS1 digest and epoch. Evaluator admission remains
    /// closed until this execution-channel exchange completes.
    pub(crate) fn synchronize_revocation(
        &self,
        admitted: &AdmittedSandboxProvider,
        request_id: [u8; 16],
        nonce: [u8; 16],
        timeout: Duration,
    ) -> Result<(), SelectorBoundaryError> {
        self.authenticated_describe(admitted, request_id, nonce, timeout)
            .map(drop)
    }

    /// One SDQ1 exchange on the execute socket: the exact SDY1 bytes the selected
    /// provider answered, after they pass authentication against the admitted policy.
    pub(crate) fn authenticated_describe(
        &self,
        admitted: &AdmittedSandboxProvider,
        request_id: [u8; 16],
        nonce: [u8; 16],
        timeout: Duration,
    ) -> Result<Vec<u8>, SelectorBoundaryError> {
        admitted
            .describe_request(request_id, nonce)
            .map_err(artifact_invalid)
            .and_then(|(request, bytes)| {
                Deadline::new(timeout).map(|deadline| (request, bytes, deadline))
            })
            .and_then(|(request, bytes, deadline)| {
                self.exchange_on_execute_socket(
                    &bytes,
                    &deadline,
                    |_| Ok(()),
                    || {},
                    |_| Ok::<_, SelectorBoundaryError>(false),
                )
                .map(|exchanged| (request, exchanged))
            })
            .and_then(|(request, (response, process))| {
                admitted
                    .authenticate_describe_response(&response, &request)
                    .map_err(artifact_invalid)
                    .map(|()| (response, process))
            })
            .and_then(|(response, process)| self.bind_admitted_process(process).map(|()| response))
    }

    /// One request frame, write EOF, the answer frames and read EOF on the
    /// execute socket. `check` sees the connected provider process before any
    /// byte is written, and `sent` runs once the request frame is written and
    /// the write side is closed, before the answer is read. Each frame read is
    /// first shown to `interim`: one it consumes is an interim record and the
    /// next frame is read; the first one it declines is the answer.
    fn exchange_on_execute_socket<E: From<SelectorBoundaryError>>(
        &self,
        request: &[u8],
        deadline: &Deadline,
        check: impl FnOnce(ProviderProcessIdentity) -> Result<(), SelectorBoundaryError>,
        sent: impl FnOnce(),
        mut interim: impl FnMut(&[u8]) -> Result<bool, E>,
    ) -> Result<(Vec<u8>, ProviderProcessIdentity), E> {
        connect_before_deadline(&self.execute_endpoint, deadline)
            .and_then(|connected| check(connected.process).map(|()| connected))
            .and_then(|mut connected| {
                write_frame(&mut connected.stream, request, deadline)
                    .map_err(selector_unavailable)
                    .map(|()| connected)
            })
            .and_then(|connected| {
                connected
                    .stream
                    .shutdown(std::net::Shutdown::Write)
                    .map_err(selector_unavailable)
                    .map(|()| {
                        sent();
                        connected
                    })
            })
            .map_err(E::from)
            .and_then(|mut connected| {
                read_answer(&mut connected.stream, deadline, &mut interim)
                    .map(|response| (response, connected))
            })
            .and_then(|(response, mut connected)| {
                ensure_eof(&mut connected.stream, deadline)
                    .map_err(|failure| E::from(selector_unavailable(failure)))
                    .map(|()| (response, connected.process))
            })
    }

    /// Complete one committed live update over the exact admitted control process.
    pub(crate) fn complete_committed_update(
        &self,
        committed: CommittedInstallationUpdate,
        timeout: Duration,
    ) -> Result<CompletedLiveUpdate, SelectorBoundaryError> {
        self.connect_committed_update(committed, timeout)
            .and_then(|connected| Self::exchange_committed_update(connected, timeout))
    }

    fn connect_committed_update(
        &self,
        committed: CommittedInstallationUpdate,
        timeout: Duration,
    ) -> Result<ConnectedInstallationUpdate, SelectorBoundaryError> {
        committed
            .cancellation_context()
            .and_then(|context| {
                context
                    .to_canonical_cbor()
                    .map_err(artifact_invalid)
                    .map(|context_bytes| (committed, context_bytes))
            })
            .and_then(|(committed, context_bytes)| {
                self.control_endpoint
                    .connect(timeout)
                    .map(|connected| (committed, context_bytes, connected))
            })
            .and_then(|(committed, context_bytes, connected)| {
                self.require_admitted_process(connected.process).map(|()| {
                    ConnectedInstallationUpdate {
                        committed,
                        context_bytes,
                        connected,
                    }
                })
            })
    }

    fn exchange_committed_update(
        connected: ConnectedInstallationUpdate,
        timeout: Duration,
    ) -> Result<CompletedLiveUpdate, SelectorBoundaryError> {
        Deadline::new(timeout)
            .map(|deadline| (connected, deadline))
            .and_then(|(mut connected, deadline)| {
                write_frame(
                    &mut connected.connected.stream,
                    &connected.context_bytes,
                    &deadline,
                )
                .map_err(selector_unavailable)
                .map(|()| (connected, deadline))
            })
            .and_then(|(mut connected, deadline)| {
                write_frame(
                    &mut connected.connected.stream,
                    connected.committed.revocation_update_bytes(),
                    &deadline,
                )
                .map_err(selector_unavailable)
                .map(|()| (connected, deadline))
            })
            .and_then(|(connected, deadline)| {
                connected
                    .connected
                    .stream
                    .shutdown(std::net::Shutdown::Write)
                    .map_err(selector_unavailable)
                    .map(|()| (connected, deadline))
            })
            .and_then(|(mut connected, deadline)| {
                read_frame(&mut connected.connected.stream, &deadline)
                    .map_err(selector_unavailable)
                    .and_then(|response| response.ok_or(SelectorBoundaryError::SelectorUnavailable))
                    .map(|response| (connected, deadline, response))
            })
            .and_then(|(mut connected, deadline, response)| {
                ensure_eof(&mut connected.connected.stream, &deadline)
                    .map_err(selector_unavailable)
                    .map(|()| (connected.committed, response))
            })
            .and_then(|(committed, response)| {
                committed
                    .authenticate_live_acknowledgement(&response)
                    .map(|acknowledgement| (committed, response, acknowledgement))
            })
            .and_then(|(committed, response, acknowledgement)| {
                committed
                    .complete_live_update(&acknowledgement)
                    .map(|successor| CompletedLiveUpdate {
                        successor,
                        acknowledgement: response,
                        cancelled_attempt_ids: acknowledgement.cancelled_attempt_ids().to_vec(),
                    })
            })
    }

    /// One RCC1 and one RCU1 on the control socket of the admitted provider process, and the
    /// RCA1 frame it answers with. The caller authenticates the answer.
    #[cfg(feature = "test-support")]
    pub(crate) fn exchange_revocation(
        &self,
        context_bytes: &[u8],
        update_bytes: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, SelectorBoundaryError> {
        let deadline = Deadline::new(timeout)?;
        let mut connected = connect_before_deadline(&self.control_endpoint, &deadline)?;
        self.require_admitted_process(connected.process)?;
        write_frame(&mut connected.stream, context_bytes, &deadline)
            .map_err(selector_unavailable)?;
        write_frame(&mut connected.stream, update_bytes, &deadline)
            .map_err(selector_unavailable)?;
        connected
            .stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(selector_unavailable)?;
        let response = read_frame(&mut connected.stream, &deadline)
            .map_err(selector_unavailable)?
            .ok_or(SelectorBoundaryError::SelectorUnavailable)?;
        ensure_eof(&mut connected.stream, &deadline).map_err(selector_unavailable)?;
        Ok(response)
    }

    /// Execute exact constructed SPX1/input bytes and authenticate the full reply.
    ///
    /// A connection loss gets one exact recovery connection. Invalid frames or
    /// evidence fail closed without retry; a second incomplete connection fails.
    ///
    /// # Errors
    /// Returns whether the failure occurred before or after authentication of
    /// the one retained AGR1 grant.
    pub(crate) fn execute_staged(
        &self,
        admitted: &AdmittedSandboxProvider,
        commitment: &SelectorGrantCommitment,
        evaluation: &crate::evaluator_protocol::EvaluationRequest,
        spx1: &[u8],
        input: &mut dyn ReadSeek,
        watchdog: Duration,
        admission: &mut dyn ProviderRequestAdmission,
    ) -> Result<AuthenticatedProviderTerminal, ProviderTransportError> {
        let request =
            SandboxExecuteRequest::from_canonical_cbor(spx1).map_err(transport_before_admission)?;
        if evaluation.request_digest != request.authority.evr1_digest {
            return Err(ProviderTransportError::BeforeAdmission);
        }
        let evaluation = evaluation
            .to_canonical_cbor()
            .map_err(transport_before_admission)?;
        validate_staged_input(&request.adapter_input, input).map_err(transport_before_admission)?;
        let deadline = Deadline::new(watchdog).map_err(transport_before_admission)?;
        let mut retained_grant = None;
        let mut progress = ProviderRequestProgress {
            retained_grant: &mut retained_grant,
            admission,
        };
        let source = ExecuteSource {
            request,
            evaluation: &evaluation,
            commitment,
            bytes: spx1,
        };
        self.execute_initial_attempt(admitted, &source, input, &deadline, &mut progress)
            .and_then(|first| {
                first.map_or_else(
                    || {
                        self.execute_retry_attempt(
                            admitted,
                            &source,
                            input,
                            &deadline,
                            &mut progress,
                        )
                    },
                    Ok,
                )
            })
    }

    fn execute_initial_attempt(
        &self,
        admitted: &AdmittedSandboxProvider,
        source: &ExecuteSource<'_>,
        input: &mut dyn ReadSeek,
        deadline: &Deadline,
        progress: &mut ProviderRequestProgress<'_>,
    ) -> Result<Option<AuthenticatedProviderTerminal>, ProviderTransportError> {
        let first = self.execute_admitted_attempt(admitted, source, input, deadline, progress)?;
        match first {
            Ok(execution) => Ok(Some(execution)),
            Err(ReceiveFailure::Invalid) => Err(classify_receive_failure(
                progress.retained_grant.as_ref(),
                PostAdmissionProviderFailure::EvidenceInvalid,
            )),
            Err(ReceiveFailure::Incomplete) => Ok(None),
        }
    }

    fn execute_retry_attempt(
        &self,
        admitted: &AdmittedSandboxProvider,
        source: &ExecuteSource<'_>,
        input: &mut dyn ReadSeek,
        deadline: &Deadline,
        progress: &mut ProviderRequestProgress<'_>,
    ) -> Result<AuthenticatedProviderTerminal, ProviderTransportError> {
        let retry = self.execute_admitted_attempt(admitted, source, input, deadline, progress)?;
        match retry {
            Ok(execution) => Ok(execution),
            Err(ReceiveFailure::Invalid) => Err(classify_receive_failure(
                progress.retained_grant.as_ref(),
                PostAdmissionProviderFailure::EvidenceInvalid,
            )),
            Err(ReceiveFailure::Incomplete) => Err(classify_receive_failure(
                progress.retained_grant.as_ref(),
                PostAdmissionProviderFailure::TerminalUnavailable,
            )),
        }
    }

    fn execute_admitted_attempt(
        &self,
        admitted: &AdmittedSandboxProvider,
        source: &ExecuteSource<'_>,
        input: &mut dyn ReadSeek,
        deadline: &Deadline,
        progress: &mut ProviderRequestProgress<'_>,
    ) -> Result<Result<AuthenticatedProviderTerminal, ReceiveFailure>, ProviderTransportError> {
        progress
            .admission
            .begin()
            .map_err(|refusal| match refusal {
                ProviderTransportError::BeforeAdmission => {
                    // A closed generation can forbid recovery, but cannot undo
                    // the AGR1 already authenticated on the original connection.
                    classify_receive_failure(
                        progress.retained_grant.as_ref(),
                        PostAdmissionProviderFailure::TerminalUnavailable,
                    )
                }
                ProviderTransportError::AfterAdmission { .. } => refusal,
            })?;
        let result = self.execute_once(admitted, source, input, deadline, progress);
        progress.admission.entered();
        Ok(result)
    }

    #[cfg(test)]
    #[cfg_attr(coverage_nightly, coverage(off))]
    pub(crate) fn execute(
        &self,
        admitted: &AdmittedSandboxProvider,
        commitment: &SelectorGrantCommitment,
        evaluation: &crate::evaluator_protocol::EvaluationRequest,
        spx1: &[u8],
        input: &[u8],
        watchdog: Duration,
    ) -> Result<AuthenticatedProviderTerminal, ProviderTransportError> {
        self.execute_staged(
            admitted,
            commitment,
            evaluation,
            spx1,
            &mut std::io::Cursor::new(input),
            watchdog,
            &mut UnfencedProviderRequest,
        )
    }

    fn execute_once(
        &self,
        admitted: &AdmittedSandboxProvider,
        source: &ExecuteSource<'_>,
        input: &mut dyn ReadSeek,
        deadline: &Deadline,
        progress: &mut ProviderRequestProgress<'_>,
    ) -> Result<AuthenticatedProviderTerminal, ReceiveFailure> {
        let ExecuteSource {
            request,
            commitment,
            ..
        } = source;
        deadline
            .remaining()
            .and_then(|remaining| {
                self.execute_endpoint
                    .connect(remaining)
                    .and_then(|connected| {
                        self.require_admitted_process(connected.process)
                            .map(|()| connected.stream)
                    })
                    .map_err(receive_incomplete)
            })
            .and_then(|mut stream| {
                read_initial_response(&mut stream, source, deadline).and_then(|first| {
                    record_magic(&first).and_then(|magic| match magic.as_str() {
                        "AGR1" => authenticate_initial_grant(
                            admitted,
                            commitment,
                            request,
                            progress.retained_grant,
                            &first,
                        )
                        .and_then(|grant| {
                            progress.admission.granted(grant.grant_digest());
                            write_input(&mut stream, request, input, deadline)
                                .and_then(|()| {
                                    stream
                                        .shutdown(std::net::Shutdown::Write)
                                        .map_err(receive_incomplete)
                                })
                                .and_then(|()| {
                                    progress.admission.entered();
                                    read_admitted_response(
                                        &mut stream,
                                        admitted,
                                        request,
                                        deadline,
                                        first,
                                        grant,
                                    )
                                })
                        }),
                        "SPE1" if progress.retained_grant.is_none() => stream
                            .shutdown(std::net::Shutdown::Write)
                            .map_err(receive_incomplete)
                            .and_then(|()| {
                                read_error_response(&mut stream, admitted, request, deadline, first)
                            }),
                        _ => Err(ReceiveFailure::Invalid),
                    })
                })
            })
    }
}

struct ExecuteSource<'a> {
    request: SandboxExecuteRequest,
    evaluation: &'a [u8],
    commitment: &'a SelectorGrantCommitment,
    bytes: &'a [u8],
}

fn read_initial_response(
    stream: &mut UnixStream,
    source: &ExecuteSource<'_>,
    deadline: &Deadline,
) -> Result<Vec<u8>, ReceiveFailure> {
    write_frame(stream, source.evaluation, deadline)
        .and_then(|()| write_frame(stream, source.bytes, deadline))
        .and_then(|()| read_frame(stream, deadline))
        .and_then(|first| first.ok_or(ReceiveFailure::Incomplete))
}

fn validate_connected_endpoint(
    before: (u64, u64),
    after: (u64, u64),
    peer_owner: u32,
    expected_owner: u32,
) -> Result<(), SelectorBoundaryError> {
    if before != after || peer_owner != expected_owner {
        Err(SelectorBoundaryError::ArtifactInvalid)
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReceiveFailure {
    Incomplete,
    Invalid,
}

struct Deadline {
    expires_at: Instant,
}

impl Deadline {
    fn new(duration: Duration) -> Result<Self, SelectorBoundaryError> {
        Instant::now()
            .checked_add(duration)
            .map(|expires_at| Self { expires_at })
            .ok_or(SelectorBoundaryError::SelectorUnavailable)
    }

    fn remaining(&self) -> Result<Duration, ReceiveFailure> {
        self.expires_at
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(ReceiveFailure::Incomplete)
    }

    fn set_read(&self, stream: &UnixStream) -> Result<(), ReceiveFailure> {
        self.remaining().and_then(|remaining| {
            stream
                .set_read_timeout(Some(remaining))
                .map_err(receive_incomplete)
        })
    }

    fn set_write(&self, stream: &UnixStream) -> Result<(), ReceiveFailure> {
        self.remaining().and_then(|remaining| {
            stream
                .set_write_timeout(Some(remaining))
                .map_err(receive_incomplete)
        })
    }
}

fn wait_for_connection(descriptor: &impl AsFd, timeout: Duration) -> rustix::io::Result<()> {
    i64::try_from(timeout.as_secs())
        .map_err(invalid_errno)
        .and_then(|seconds| {
            let timeout = Timespec {
                tv_sec: seconds,
                tv_nsec: timeout.subsec_nanos().into(),
            };
            let mut descriptors = [PollFd::new(descriptor, PollFlags::OUT)];
            poll(&mut descriptors, Some(&timeout))
        })
        .and_then(|ready| socket_error(descriptor).map(|error| (ready, error)))
        .and_then(|(ready, error)| ensure_connected_poll(ready, error))
}

const fn ensure_connected_poll(
    ready: usize,
    error: rustix::io::Result<()>,
) -> rustix::io::Result<()> {
    if ready == 0 || error.is_err() {
        return Err(rustix::io::Errno::TIMEDOUT);
    }
    Ok(())
}

fn validate_staged_input(
    descriptor: &PayloadDescriptor,
    input: &mut dyn ReadSeek,
) -> Result<(), SelectorBoundaryError> {
    input.seek(SeekFrom::Start(0)).map_err(io_error)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.SandboxInputBytes.v1\0");
    let mut length = 0_u64;
    let mut buffer = [0; 16 * 1024];
    loop {
        let read = input.read(&mut buffer).map_err(io_error)?;
        if read == 0 {
            break;
        }
        length = length
            .checked_add(read as u64)
            .ok_or(SelectorBoundaryError::ArtifactInvalid)?;
        if length > descriptor.byte_length {
            return Err(SelectorBoundaryError::ArtifactInvalid);
        }
        hasher.update(&buffer[..read]);
    }
    input.seek(SeekFrom::Start(0)).map_err(io_error)?;
    if length == descriptor.byte_length && hasher.finalize().as_bytes() == &descriptor.digest {
        Ok(())
    } else {
        Err(SelectorBoundaryError::ArtifactInvalid)
    }
}

fn write_input(
    stream: &mut UnixStream,
    request: &SandboxExecuteRequest,
    input: &mut dyn ReadSeek,
    deadline: &Deadline,
) -> Result<(), ReceiveFailure> {
    input.seek(SeekFrom::Start(0)).map_err(receive_incomplete)?;
    let mut index = 0_usize;
    loop {
        let mut bytes = Vec::with_capacity(CHUNK_BYTES);
        (&mut *input)
            .take(CHUNK_BYTES as u64)
            .read_to_end(&mut bytes)
            .map_err(receive_incomplete)?;
        if bytes.is_empty() {
            return Ok(());
        }
        let chunk = encode_input_chunk(request, index as u64, &bytes)?;
        write_frame(stream, &chunk, deadline)?;
        index += 1;
    }
}

fn encode_input_chunk(
    request: &SandboxExecuteRequest,
    index: u64,
    bytes: &[u8],
) -> Result<Vec<u8>, ReceiveFailure> {
    index
        .checked_mul(CHUNK_BYTES as u64)
        .ok_or(ReceiveFailure::Invalid)
        .and_then(|offset| {
            let unsigned = Value::Array(vec![
                Value::Text("SBC1".to_owned()),
                Value::Integer(1_u64.into()),
                Value::Bytes(request.request_digest.to_vec()),
                Value::Bytes(request.request.request_id.to_vec()),
                Value::Bytes(request.attempt_id.to_vec()),
                Value::Integer(0_u64.into()),
                Value::Integer(index.into()),
                Value::Integer(offset.into()),
                Value::Bytes(bytes.to_vec()),
            ]);
            encode_value(&unsigned).and_then(|encoded| {
                let digest = record_digest("SBC1", &encoded);
                encode_value(&Value::Array(vec![unsigned, Value::Bytes(digest.to_vec())]))
            })
        })
}

#[cfg(test)]
fn read_response(
    stream: &mut UnixStream,
    admitted: &AdmittedSandboxProvider,
    commitment: &SelectorGrantCommitment,
    request: &SandboxExecuteRequest,
    deadline: &Deadline,
    retained_grant: &mut Option<RetainedGrant>,
) -> Result<AuthenticatedProviderTerminal, ReceiveFailure> {
    read_frame(stream, deadline)
        .and_then(|first| first.ok_or(ReceiveFailure::Incomplete))
        .and_then(|first| record_magic(&first).map(|magic| (first, magic)))
        .and_then(|(first, magic)| match magic.as_str() {
            "AGR1" => {
                let grant = authenticate_initial_grant(
                    admitted,
                    commitment,
                    request,
                    retained_grant,
                    &first,
                )?;
                read_admitted_response(stream, admitted, request, deadline, first, grant)
            }
            "SPE1" if retained_grant.is_none() => {
                read_error_response(stream, admitted, request, deadline, first)
            }
            "SPY1" => ensure_eof(stream, deadline).and(Err(ReceiveFailure::Invalid)),
            _ => Err(ReceiveFailure::Invalid),
        })
}

fn authenticate_initial_grant(
    admitted: &AdmittedSandboxProvider,
    commitment: &SelectorGrantCommitment,
    request: &SandboxExecuteRequest,
    retained: &mut Option<RetainedGrant>,
    bytes: &[u8],
) -> Result<crate::sandbox_provider_protocol::AuthenticatedAdmissionGrant, ReceiveFailure> {
    verify_retained_grant(retained.as_ref(), bytes)?;
    let grant = admitted
        .authenticate_selector_grant(bytes, request, commitment)
        .map_err(receive_invalid)?;
    retain_authenticated_grant(retained, bytes.to_vec(), grant.grant_digest());
    Ok(grant)
}

fn read_admitted_response(
    stream: &mut UnixStream,
    admitted: &AdmittedSandboxProvider,
    request: &SandboxExecuteRequest,
    deadline: &Deadline,
    grant_bytes: Vec<u8>,
    grant: crate::sandbox_provider_protocol::AuthenticatedAdmissionGrant,
) -> Result<AuthenticatedProviderTerminal, ReceiveFailure> {
    read_audit_and_receipt(stream, deadline)
        .map(|(audit, receipt)| (grant, audit, receipt))
        .and_then(|(grant, audit_bytes, receipt_bytes)| {
            admitted
                .authenticate_receipt(&receipt_bytes, &grant)
                .map_err(receive_invalid)
                .map(|receipt| (grant, audit_bytes, receipt_bytes, receipt))
        })
        .and_then(|state| {
            read_output_frames(stream, deadline)
                .map(|(file, chunks, result)| (state, file, chunks, result))
        })
        .and_then(
            |((grant, audit_bytes, receipt_bytes, receipt), file, chunks, result_bytes)| {
                admitted
                    .authenticate_terminal_result(&result_bytes, request, &grant, &receipt)
                    .map_err(receive_invalid)
                    .map(|result| {
                        (
                            grant,
                            audit_bytes,
                            receipt_bytes,
                            receipt,
                            file,
                            chunks,
                            result_bytes,
                            result,
                        )
                    })
            },
        )
        .and_then(|state| ensure_eof(stream, deadline).map(|()| state))
        .and_then(
            |(grant, audit_bytes, receipt_bytes, receipt, file, chunks, result_bytes, result)| {
                // The authenticated chain ends at the digest the signed SPR1
                // names, so this is the last SAU1's self-digest.
                let final_sau1 = receipt.sau1_digest;
                admitted
                    .authenticate_audit_chain(&audit_bytes, &receipt, &result)
                    .map_err(receive_invalid)
                    .map(|_| {
                        (
                            grant,
                            audit_bytes,
                            receipt_bytes,
                            file,
                            chunks,
                            result_bytes,
                            result,
                            final_sau1,
                        )
                    })
            },
        )
        .and_then(
            |(
                grant,
                audit_bytes,
                receipt_bytes,
                file,
                chunks,
                result_bytes,
                result,
                final_sau1,
            )| {
                stage_output(file, chunks, request, &result).map(|output| {
                    AuthenticatedProviderTerminal::Execution(AuthenticatedProviderExecution {
                        frames: Box::new(AuthenticatedProviderFrames::new(
                            grant_bytes,
                            receipt_bytes,
                            result_bytes,
                            audit_bytes,
                        )),
                        agr1_digest: grant.grant_digest(),
                        spy1_digest: result.result_digest(),
                        final_sau1_digest: final_sau1,
                        output,
                    })
                })
            },
        )
}

fn read_error_response(
    stream: &mut UnixStream,
    admitted: &AdmittedSandboxProvider,
    request: &SandboxExecuteRequest,
    deadline: &Deadline,
    error_bytes: Vec<u8>,
) -> Result<AuthenticatedProviderTerminal, ReceiveFailure> {
    ensure_eof(stream, deadline)
        .and_then(|()| {
            admitted
                .authenticate_selector_error(&error_bytes, request)
                .map_err(receive_invalid)
        })
        .map(|()| AuthenticatedProviderTerminal::Error(error_bytes))
}

fn verify_retained_grant(
    retained_grant: Option<&RetainedGrant>,
    current: &[u8],
) -> Result<(), ReceiveFailure> {
    if retained_grant.is_some_and(|previous| previous.bytes.as_slice() != current) {
        return Err(ReceiveFailure::Invalid);
    }
    Ok(())
}

fn retain_authenticated_grant(
    retained_grant: &mut Option<RetainedGrant>,
    bytes: Vec<u8>,
    digest: [u8; 32],
) {
    if retained_grant.is_none() {
        *retained_grant = Some(RetainedGrant { bytes, digest });
    }
}

fn classify_receive_failure(
    retained_grant: Option<&RetainedGrant>,
    failure: PostAdmissionProviderFailure,
) -> ProviderTransportError {
    retained_grant.map_or(ProviderTransportError::BeforeAdmission, |grant| {
        ProviderTransportError::AfterAdmission {
            agr1_digest: grant.digest,
            failure,
        }
    })
}

fn read_audit_and_receipt(
    stream: &mut UnixStream,
    deadline: &Deadline,
) -> Result<(Vec<Vec<u8>>, Vec<u8>), ReceiveFailure> {
    let mut records = Vec::new();
    let mut audit_bytes = 0;
    loop {
        let frame = read_frame(stream, deadline)?.ok_or(ReceiveFailure::Incomplete)?;
        match record_magic(&frame)?.as_str() {
            "SAU1" if records.len() < MAX_AUDIT_RECORDS => {
                audit_bytes = checked_audit_bytes(audit_bytes, frame.len())?;
                records.push(frame);
            }
            "SPR1" => return Ok((records, frame)),
            _ => return Err(ReceiveFailure::Invalid),
        }
    }
}

fn checked_audit_bytes(current: usize, next: usize) -> Result<usize, ReceiveFailure> {
    current
        .checked_add(next)
        .filter(|total| *total <= MAX_AUDIT_BYTES)
        .ok_or(ReceiveFailure::Invalid)
}

fn read_output_frames(
    stream: &mut UnixStream,
    deadline: &Deadline,
) -> Result<(tempfile::NamedTempFile, Vec<ChunkMeta>, Vec<u8>), ReceiveFailure> {
    let mut file = tempfile::NamedTempFile::new().map_err(receive_incomplete)?;
    let mut chunks = Vec::new();
    loop {
        let frame = read_frame(stream, deadline)?.ok_or(ReceiveFailure::Incomplete)?;
        match record_magic(&frame)?.as_str() {
            "SBC1" if chunks.len() < 128 => {
                let chunk =
                    SandboxPayloadChunk::from_canonical_cbor(&frame).map_err(receive_invalid)?;
                file.write_all(&chunk.bytes).map_err(receive_incomplete)?;
                chunks.push(ChunkMeta::from(&chunk));
            }
            "SPY1" => return Ok((file, chunks, frame)),
            _ => return Err(ReceiveFailure::Invalid),
        }
    }
}

#[derive(Clone)]
struct ChunkMeta {
    parent_digest: [u8; 32],
    request_id: [u8; 16],
    attempt_id: [u8; 16],
    direction: PayloadDirection,
    index: u64,
    offset: u64,
    chunk_digest: [u8; 32],
    length: usize,
}

impl From<&SandboxPayloadChunk> for ChunkMeta {
    fn from(chunk: &SandboxPayloadChunk) -> Self {
        Self {
            parent_digest: chunk.parent_digest,
            request_id: chunk.request_id,
            attempt_id: chunk.attempt_id,
            direction: chunk.direction,
            index: chunk.index,
            offset: chunk.offset,
            chunk_digest: chunk.chunk_digest,
            length: chunk.bytes.len(),
        }
    }
}

fn stage_output(
    mut file: tempfile::NamedTempFile,
    chunks: Vec<ChunkMeta>,
    request: &SandboxExecuteRequest,
    result: &AuthenticatedSandboxProviderResult,
) -> Result<Option<StagedProviderOutput>, ReceiveFailure> {
    match result.output.as_ref() {
        Some(descriptor) => {
            let validator = PayloadStreamValidator::new(
                result.result_digest(),
                request.request.request_id,
                request.attempt_id,
                PayloadDirection::Output,
                descriptor.clone(),
            )
            .map_err(receive_invalid);
            validator.and_then(|mut validator| {
                file.seek(SeekFrom::Start(0))
                    .map_err(receive_incomplete)
                    .and_then(|_| {
                        chunks.into_iter().try_for_each(|chunk| {
                            let mut bytes = vec![0; chunk.length];
                            file.read_exact(&mut bytes)
                                .map_err(receive_incomplete)
                                .and_then(|()| {
                                    validator
                                        .accept(&SandboxPayloadChunk {
                                            parent_digest: chunk.parent_digest,
                                            request_id: chunk.request_id,
                                            attempt_id: chunk.attempt_id,
                                            direction: chunk.direction,
                                            index: chunk.index,
                                            offset: chunk.offset,
                                            bytes,
                                            chunk_digest: chunk.chunk_digest,
                                        })
                                        .map_err(receive_invalid)
                                })
                        })
                    })
                    .and_then(|()| validator.finish().map_err(receive_invalid))
                    .map(|()| Some(StagedProviderOutput::new(file, descriptor.clone())))
            })
        }
        None if chunks.is_empty() => Ok(None),
        None => Err(ReceiveFailure::Invalid),
    }
}

fn write_frame(
    stream: &mut UnixStream,
    bytes: &[u8],
    deadline: &Deadline,
) -> Result<(), ReceiveFailure> {
    control_framing::write_frame(
        &mut DeadlineStream { stream, deadline },
        bytes,
        CONTROL_LIMIT,
    )
    .map_err(frame_receive_failure)
}

fn read_frame(
    stream: &mut UnixStream,
    deadline: &Deadline,
) -> Result<Option<Vec<u8>>, ReceiveFailure> {
    control_framing::read_frame(&mut DeadlineStream { stream, deadline }, CONTROL_LIMIT)
        .map_err(frame_receive_failure)
}

/// Frames of one answer: each one `interim` consumes is skipped, the first
/// one it declines is the answer.
fn read_answer<E: From<SelectorBoundaryError>>(
    stream: &mut UnixStream,
    deadline: &Deadline,
    interim: &mut impl FnMut(&[u8]) -> Result<bool, E>,
) -> Result<Vec<u8>, E> {
    loop {
        let frame = read_frame(stream, deadline)
            .map_err(selector_unavailable)
            .and_then(|frame| frame.ok_or(SelectorBoundaryError::SelectorUnavailable))
            .map_err(E::from)?;
        if !interim(&frame)? {
            return Ok(frame);
        }
    }
}

fn ensure_eof(stream: &mut UnixStream, deadline: &Deadline) -> Result<(), ReceiveFailure> {
    control_framing::require_eof(&mut DeadlineStream { stream, deadline })
        .map_err(frame_receive_failure)
}

struct DeadlineStream<'a> {
    stream: &'a mut UnixStream,
    deadline: &'a Deadline,
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.deadline
            .set_read(self.stream)
            .map_err(deadline_io_error)?;
        self.stream.read(bytes)
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.deadline
            .set_write(self.stream)
            .map_err(deadline_io_error)?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

fn deadline_io_error(_: ReceiveFailure) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, "control deadline expired")
}

const fn frame_receive_failure(error: ControlFrameError) -> ReceiveFailure {
    match error {
        ControlFrameError::Invalid => ReceiveFailure::Invalid,
        ControlFrameError::Io => ReceiveFailure::Incomplete,
    }
}

fn record_magic(bytes: &[u8]) -> Result<String, ReceiveFailure> {
    let value: Value = ciborium::from_reader(bytes).map_err(receive_invalid)?;
    let Value::Array(wrapper) = value else {
        return Err(ReceiveFailure::Invalid);
    };
    let Some(Value::Array(unsigned)) = wrapper.first() else {
        return Err(ReceiveFailure::Invalid);
    };
    let Some(Value::Text(magic)) = unsigned.first() else {
        return Err(ReceiveFailure::Invalid);
    };
    Ok(magic.clone())
}

fn encode_value(value: &Value) -> Result<Vec<u8>, ReceiveFailure> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)
        .map_err(receive_invalid)
        .map(|()| bytes)
}

fn record_digest(magic: &str, unsigned: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.");
    hasher.update(magic.as_bytes());
    hasher.update(b".v1\0");
    hasher.update(unsigned);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
fn payload_digest(direction: PayloadDirection, bytes: &[u8]) -> [u8; 32] {
    let domain = match direction {
        PayloadDirection::Input => b"PiglorOS.SandboxInputBytes.v1\0".as_slice(),
        PayloadDirection::Output => b"PiglorOS.SandboxOutputBytes.v1\0".as_slice(),
    };
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

fn endpoint_metadata(
    path: &Path,
    expected_identity: Option<(u64, u64)>,
    expected_owner: u32,
) -> Result<Metadata, SelectorBoundaryError> {
    let metadata = std::fs::symlink_metadata(path).map_err(selector_unavailable)?;
    let identity_matches = expected_identity
        .is_none_or(|(device, inode)| metadata.dev() == device && metadata.ino() == inode);
    if !metadata.file_type().is_socket()
        || metadata.uid() != expected_owner
        || metadata.mode() & 0o7777 != 0o600
        || !identity_matches
    {
        return Err(SelectorBoundaryError::ArtifactInvalid);
    }
    Ok(metadata)
}

fn root_owned_ancestors(path: &Path) -> bool {
    let Some(relative_parent) = path
        .parent()
        .and_then(|parent| parent.strip_prefix("/").ok())
    else {
        return false;
    };
    std::fs::File::open("/")
        .is_ok_and(|root| open_directory_chain(root, relative_parent, ROOT_UID).is_ok())
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::os::unix::net::UnixListener;

    use std::os::unix::fs::PermissionsExt;

    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    struct FaultingReadSeek {
        seek_count: usize,
        fail_seek_at: Option<usize>,
        fail_read: bool,
    }

    impl Read for FaultingReadSeek {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            if self.fail_read {
                Err(std::io::Error::other("injected read failure"))
            } else {
                Ok(0)
            }
        }
    }

    impl Seek for FaultingReadSeek {
        fn seek(&mut self, _: SeekFrom) -> std::io::Result<u64> {
            self.seek_count += 1;
            if self.fail_seek_at == Some(self.seek_count) {
                Err(std::io::Error::other("injected seek failure"))
            } else {
                Ok(0)
            }
        }
    }

    fn synchronize_control_reply(
        fixture: &crate::selector_transport_test_fixture::TransportAdmissionFixture,
        response: Option<(Vec<u8>, Vec<u8>)>,
    ) -> TestResult<Result<Vec<u8>, SelectorBoundaryError>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("control.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let provider = std::thread::spawn(move || -> std::io::Result<()> {
            let (mut stream, _) = listener.accept()?;
            let mut prefix = [0; 4];
            stream.read_exact(&mut prefix)?;
            let request_length =
                usize::try_from(u32::from_be_bytes(prefix)).map_err(std::io::Error::other)?;
            let mut request = vec![0; request_length];
            stream.read_exact(&mut request)?;
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing)?;
            if let Some((response, trailing)) = response {
                let response_length =
                    u32::try_from(response.len()).map_err(std::io::Error::other)?;
                stream.write_all(&response_length.to_be_bytes())?;
                stream.write_all(&response)?;
                stream.write_all(&trailing)?;
            }
            stream.shutdown(std::net::Shutdown::Write)
        });
        let transport = ProviderTransport::from_path_for_test(&path)?;
        let result = transport.authenticated_describe(
            &fixture.provider,
            fixture.describe_request_id,
            fixture.describe_nonce,
            Duration::from_secs(1),
        );
        provider.join().map_err(|_| "provider thread panicked")??;
        Ok(result)
    }

    struct CommittedUpdateControl {
        transport: ProviderTransport,
        _directory: tempfile::TempDir,
        _fixture: crate::selector::installation::tests::updates::UpdateFixture,
        committed: crate::selector::installation::authority::CommittedInstallationUpdate,
        provider: std::thread::JoinHandle<std::io::Result<()>>,
    }

    fn committed_update_control_reply(
        response_trailing: Vec<u8>,
    ) -> TestResult<CommittedUpdateControl> {
        let (fixture, committed, _signer) =
            crate::selector::installation::tests::updates::committed_update_fixture()?;
        let committed =
            std::sync::Arc::into_inner(committed).ok_or("committed update still shared")?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("control.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let provider = std::thread::spawn(move || -> std::io::Result<()> {
            let (mut stream, _) = listener.accept()?;
            let context = read_test_frame(&mut stream)?;
            let update = read_test_frame(&mut stream)?;
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing)?;
            if !trailing.is_empty() {
                return Err(std::io::Error::other("unexpected request trailing bytes"));
            }
            let response =
                crate::selector::installation::tests::updates::acknowledgement_for_control_frames(
                    &context, &update,
                )
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            let length = u32::try_from(response.len()).map_err(std::io::Error::other)?;
            stream.write_all(&length.to_be_bytes())?;
            stream.write_all(&response)?;
            stream.write_all(&response_trailing)?;
            stream.shutdown(std::net::Shutdown::Write)
        });
        let transport = ProviderTransport::from_path_for_test(&path)?;
        Ok(CommittedUpdateControl {
            transport,
            _directory: directory,
            _fixture: fixture,
            committed,
            provider,
        })
    }

    fn read_test_frame(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
        let mut prefix = [0; 4];
        stream.read_exact(&mut prefix)?;
        let length = usize::try_from(u32::from_be_bytes(prefix)).map_err(std::io::Error::other)?;
        let mut frame = vec![0; length];
        stream.read_exact(&mut frame)?;
        Ok(frame)
    }

    #[test]
    fn committed_update_transport_publishes_only_an_exact_terminal_reply() -> TestResult {
        let valid = committed_update_control_reply(Vec::new())?;
        let completed = valid
            .transport
            .complete_committed_update(valid.committed, Duration::from_secs(1))?;
        assert!(!completed.acknowledgement.is_empty());
        assert_ne!(completed.successor.installed().manifest().digest(), [0; 32]);
        assert_eq!(completed.cancelled_attempt_ids, vec![[42; 16]]);
        valid
            .provider
            .join()
            .map_err(|_| "provider thread panicked")??;

        let trailing = committed_update_control_reply(vec![1])?;
        assert!(trailing
            .transport
            .complete_committed_update(trailing.committed, Duration::from_secs(1))
            .is_err());
        trailing
            .provider
            .join()
            .map_err(|_| "provider thread panicked")??;
        Ok(())
    }

    #[test]
    fn committed_update_exchange_budget_starts_after_control_connect() -> TestResult {
        let valid = committed_update_control_reply(Vec::new())?;
        let connected = valid
            .transport
            .connect_committed_update(valid.committed, Duration::from_secs(1))?;
        std::thread::sleep(Duration::from_millis(150));
        let completed =
            ProviderTransport::exchange_committed_update(connected, Duration::from_millis(100))?;
        assert!(!completed.acknowledgement.is_empty());
        assert_ne!(completed.successor.installed().manifest().digest(), [0; 32]);
        valid
            .provider
            .join()
            .map_err(|_| "provider thread panicked")??;
        Ok(())
    }

    #[cfg(feature = "test-support")]
    type RevocationFrames = std::thread::JoinHandle<std::io::Result<(Vec<u8>, Vec<u8>)>>;

    #[cfg(feature = "test-support")]
    fn revocation_provider(
        path: &Path,
        answer: Option<(&'static [u8], &'static [u8])>,
    ) -> TestResult<RevocationFrames> {
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(std::thread::spawn(move || {
            let (mut stream, _) = listener.accept()?;
            let context = read_test_frame(&mut stream)?;
            let update = read_test_frame(&mut stream)?;
            let mut trailing = Vec::new();
            stream.read_to_end(&mut trailing)?;
            if let Some((response, extra)) = answer {
                let length = u32::try_from(response.len()).map_err(std::io::Error::other)?;
                stream.write_all(&length.to_be_bytes())?;
                stream.write_all(response)?;
                stream.write_all(extra)?;
            }
            stream.shutdown(std::net::Shutdown::Write)?;
            Ok((context, update))
        }))
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn a_revocation_exchange_sends_both_frames_and_returns_the_one_answer() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("control.sock");
        let provider = revocation_provider(&path, Some((b"rca1", b"")))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        let answer = transport.exchange_revocation(b"rcc1", b"rcu1", Duration::from_secs(1))?;
        assert_eq!(answer, b"rca1");
        let (context, update) = provider.join().map_err(|_| "provider thread panicked")??;
        assert_eq!((context, update), (b"rcc1".to_vec(), b"rcu1".to_vec()));
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn a_revocation_exchange_without_an_exact_answer_fails() -> TestResult {
        for answer in [None, Some((b"rca1".as_slice(), b"x".as_slice()))] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("control.sock");
            let provider = revocation_provider(&path, answer)?;
            let transport = ProviderTransport::from_path_for_test(&path)?;
            let failed = transport.exchange_revocation(b"rcc1", b"rcu1", Duration::from_secs(1));
            assert_eq!(failed, Err(SelectorBoundaryError::SelectorUnavailable));
            provider.join().map_err(|_| "provider thread panicked")??;
        }
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn a_revocation_exchange_fails_on_an_unusable_frame_or_answer() -> TestResult {
        let cases: [(&[u8], &[u8], bool); 3] = [
            (b"", b"rcu1", false),
            (b"rcc1", b"", false),
            (b"rcc1", b"rcu1", true),
        ];
        for (context, update, garbled) in cases {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("control.sock");
            let provider = revocation_provider(&path, garbled.then_some((b"", b"")))?;
            let transport = ProviderTransport::from_path_for_test(&path)?;
            let failed = transport.exchange_revocation(context, update, Duration::from_secs(1));
            assert_eq!(failed, Err(SelectorBoundaryError::SelectorUnavailable));
            drop(provider);
        }
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn a_revocation_exchange_needs_the_admitted_process_and_a_listener() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("control.sock");
        let provider = revocation_provider(&path, None)?;
        let transport = ProviderTransport::from_path_for_test(&path)?.expecting(1, 1);
        let wrong = transport.exchange_revocation(b"rcc1", b"rcu1", Duration::from_secs(1));
        assert_eq!(wrong, Err(SelectorBoundaryError::ArtifactInvalid));
        drop(provider);
        let absent = ProviderTransport::from_path_for_test(&path)?;
        std::fs::remove_file(&path)?;
        assert!(absent
            .exchange_revocation(b"rcc1", b"rcu1", Duration::from_millis(100))
            .is_err());
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn a_revocation_exchange_stays_within_its_one_timeout() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("control.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        let started = Instant::now();
        let silent = transport.exchange_revocation(b"rcc1", b"rcu1", Duration::from_millis(300));
        assert_eq!(silent, Err(SelectorBoundaryError::SelectorUnavailable));
        assert!(started.elapsed() < Duration::from_millis(900));
        let expired = transport.exchange_revocation(b"rcc1", b"rcu1", Duration::ZERO);
        assert_eq!(expired, Err(SelectorBoundaryError::SelectorUnavailable));
        drop(listener);
        Ok(())
    }

    #[test]
    fn closed_error_mappers_and_connect_completion_preserve_failure_classes() -> TestResult {
        assert_eq!(artifact_invalid(()), SelectorBoundaryError::ArtifactInvalid);
        assert_eq!(
            selector_unavailable(()),
            SelectorBoundaryError::SelectorUnavailable
        );
        assert_eq!(io_error(()), SelectorBoundaryError::Io);
        assert_eq!(
            transport_before_admission(()),
            ProviderTransportError::BeforeAdmission
        );
        assert_eq!(receive_invalid(()), ReceiveFailure::Invalid);
        assert_eq!(receive_incomplete(()), ReceiveFailure::Incomplete);
        assert_eq!(invalid_errno(()), rustix::io::Errno::INVAL);

        let (descriptor, _peer) = UnixStream::pair()?;
        assert_eq!(
            complete_nonblocking_connect(Ok(()), &descriptor, Duration::from_secs(1)),
            Ok(())
        );
        assert_eq!(
            complete_nonblocking_connect(
                Err(rustix::io::Errno::CONNREFUSED),
                &descriptor,
                Duration::from_secs(1),
            ),
            Err(rustix::io::Errno::CONNREFUSED)
        );
        assert_eq!(
            complete_nonblocking_connect(
                Err(rustix::io::Errno::INPROGRESS),
                &descriptor,
                Duration::from_secs(1),
            ),
            Ok(())
        );
        assert_eq!(
            ensure_connected_poll(0, Ok(())),
            Err(rustix::io::Errno::TIMEDOUT)
        );
        assert_eq!(
            ensure_connected_poll(1, Err(rustix::io::Errno::CONNREFUSED)),
            Err(rustix::io::Errno::TIMEDOUT)
        );
        assert_eq!(ensure_connected_poll(1, Ok(())), Ok(()));
        Ok(())
    }

    #[test]
    fn provider_process_identity_is_bound_once_and_fails_closed() -> TestResult {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("constructor.sock");
        let _listener = UnixListener::bind(&path)?;
        let metadata = std::fs::symlink_metadata(&path)?;
        let endpoint = SelectedProviderEndpoint::from_identity(&path, &metadata, metadata.uid());
        let transport = provider_transport(endpoint.clone(), endpoint);
        assert_eq!(transport.execute_endpoint.path, path);
        assert_eq!(transport.control_endpoint.path, path);
        let observed = provider_process_identity(rustix::process::getpid())?;
        assert_eq!(
            transport.require_admitted_process(observed),
            Err(SelectorBoundaryError::ArtifactInvalid)
        );
        assert_eq!(transport.bind_admitted_process(observed), Ok(()));
        assert_eq!(transport.bind_admitted_process(observed), Ok(()));
        assert_eq!(
            transport.bind_admitted_process(ProviderProcessIdentity {
                start_time_ticks: observed.start_time_ticks.saturating_add(1),
                ..observed
            }),
            Err(SelectorBoundaryError::ArtifactInvalid)
        );
        assert_process_stat_boundaries(observed)?;

        // A started runtime's transport accepts exactly its main process.
        let expecting = provider_transport(
            transport.execute_endpoint.clone(),
            transport.control_endpoint.clone(),
        )
        .expecting(observed.pid, observed.start_time_ticks.saturating_add(1));
        assert_eq!(
            expecting.bind_admitted_process(observed),
            Err(SelectorBoundaryError::ArtifactInvalid)
        );
        assert_eq!(
            expecting.bind_admitted_process(ProviderProcessIdentity {
                start_time_ticks: observed.start_time_ticks.saturating_add(1),
                ..observed
            }),
            Ok(())
        );

        let poisoned = provider_transport(transport.execute_endpoint, transport.control_endpoint);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = poisoned
                .admitted_process
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::panic::resume_unwind(Box::new(()));
        }))
        .is_err());
        assert_eq!(
            poisoned.bind_admitted_process(observed),
            Err(SelectorBoundaryError::SelectorUnavailable)
        );
        assert_eq!(
            poisoned.require_admitted_process(observed),
            Err(SelectorBoundaryError::SelectorUnavailable)
        );
        Ok(())
    }

    fn assert_process_stat_boundaries(observed: ProviderProcessIdentity) -> TestResult {
        let raw_pid = rustix::process::getpid().as_raw_nonzero().get();
        let stat = std::fs::read_to_string(format!("/proc/{raw_pid}/stat"))?;
        assert_eq!(parse_provider_process_identity(raw_pid, &stat)?, observed);
        for (pid, stat) in [
            (-1, stat.as_str()),
            (1, "missing-delimiter"),
            (1, "1 (name) too few fields"),
            (1, "1 (name) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 invalid"),
        ] {
            assert_eq!(
                parse_provider_process_identity(pid, stat),
                Err(SelectorBoundaryError::ArtifactInvalid)
            );
        }
        Ok(())
    }

    #[test]
    fn control_transport_requires_the_runtime_signed_active_policy() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let (unrelated_request, _) = fixture
            .provider
            .describe_request([93; 16], fixture.describe_nonce)?;
        assert!(fixture
            .provider
            .authenticate_describe_response(&fixture.sdy1, &unrelated_request)
            .is_err());
        assert_eq!(
            synchronize_control_reply(&fixture, Some((fixture.sdy1.clone(), Vec::new())))?,
            Ok(fixture.sdy1.clone())
        );
        assert_eq!(
            synchronize_control_reply(&fixture, Some((b"not cbor".to_vec(), Vec::new())))?,
            Err(SelectorBoundaryError::ArtifactInvalid)
        );
        assert_eq!(
            synchronize_control_reply(&fixture, Some((fixture.sdy1.clone(), vec![1])))?,
            Err(SelectorBoundaryError::SelectorUnavailable)
        );
        assert_eq!(
            synchronize_control_reply(&fixture, None)?,
            Err(SelectorBoundaryError::SelectorUnavailable)
        );

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("closed-control.sock");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        drop(listener);
        assert_eq!(
            transport.synchronize_revocation(
                &fixture.provider,
                fixture.describe_request_id,
                fixture.describe_nonce,
                Duration::from_secs(1),
            ),
            Err(SelectorBoundaryError::SelectorUnavailable)
        );

        let directory = tempfile::tempdir()?;
        let path = directory.path().join("unused-control.sock");
        let _listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        assert_eq!(
            transport.synchronize_revocation(
                &fixture.provider,
                [0; 16],
                fixture.describe_nonce,
                Duration::from_secs(1),
            ),
            Err(SelectorBoundaryError::ArtifactInvalid)
        );
        Ok(())
    }

    #[test]
    fn frames_preserve_payload_and_require_a_bounded_nonempty_length() -> TestResult {
        let (mut writer, mut reader) = UnixStream::pair()?;
        let deadline = Deadline::new(Duration::from_secs(1))?;
        write_frame(&mut writer, b"provider", &deadline).map_err(|error| format!("{error:?}"))?;
        writer.shutdown(std::net::Shutdown::Write)?;
        assert_eq!(
            read_frame(&mut reader, &deadline).map_err(|error| format!("{error:?}"))?,
            Some(b"provider".to_vec())
        );
        assert_eq!(
            read_frame(&mut reader, &deadline).map_err(|error| format!("{error:?}"))?,
            None
        );
        Ok(())
    }

    #[test]
    fn frames_reject_zero_length_and_extra_trailing_bytes() -> TestResult {
        let (mut writer, mut reader) = UnixStream::pair()?;
        let deadline = Deadline::new(Duration::from_secs(1))?;
        writer.write_all(&0_u32.to_be_bytes())?;
        assert_eq!(
            read_frame(&mut reader, &deadline),
            Err(ReceiveFailure::Invalid)
        );
        let (mut writer, mut reader) = UnixStream::pair()?;
        writer.write_all(b"x")?;
        writer.shutdown(std::net::Shutdown::Write)?;
        assert_eq!(
            ensure_eof(&mut reader, &deadline),
            Err(ReceiveFailure::Invalid)
        );
        Ok(())
    }

    #[test]
    fn frame_io_closes_empty_oversized_and_truncated_boundaries() -> TestResult {
        let deadline = Deadline::new(Duration::from_secs(1))?;
        let (mut writer, _) = UnixStream::pair()?;
        assert_eq!(
            write_frame(&mut writer, &[], &deadline),
            Err(ReceiveFailure::Invalid)
        );
        assert_eq!(
            {
                let oversized = vec![0; CONTROL_LIMIT + 1];
                write_frame(&mut writer, &oversized, &deadline)
            },
            Err(ReceiveFailure::Invalid)
        );

        for bytes in [vec![0], vec![0, 0, 0], vec![0, 0, 0, 2, 1]] {
            let (mut writer, mut reader) = UnixStream::pair()?;
            writer.write_all(&bytes)?;
            writer.shutdown(std::net::Shutdown::Write)?;
            assert_eq!(
                read_frame(&mut reader, &deadline),
                Err(ReceiveFailure::Incomplete)
            );
        }
        let (mut writer, mut reader) = UnixStream::pair()?;
        writer.write_all(&u32::try_from(CONTROL_LIMIT + 1)?.to_be_bytes())?;
        writer.shutdown(std::net::Shutdown::Write)?;
        assert_eq!(
            read_frame(&mut reader, &deadline),
            Err(ReceiveFailure::Invalid)
        );

        let (writer, mut reader) = UnixStream::pair()?;
        writer.shutdown(std::net::Shutdown::Write)?;
        assert!(ensure_eof(&mut reader, &deadline).is_ok());
        Ok(())
    }

    #[test]
    fn audit_reader_returns_spr1_with_the_preceding_ordered_sau1_frames() -> TestResult {
        let (mut writer, mut reader) = UnixStream::pair()?;
        let deadline = Deadline::new(Duration::from_secs(1))?;
        let first_audit = selector_record("SAU1")?;
        let second_audit = selector_record("SAU1")?;
        let receipt = selector_record("SPR1")?;
        for frame in [&first_audit, &second_audit, &receipt] {
            write_frame(&mut writer, frame, &deadline).map_err(|error| format!("{error:?}"))?;
        }
        writer.shutdown(std::net::Shutdown::Write)?;
        assert_eq!(
            read_audit_and_receipt(&mut reader, &deadline).map_err(|error| format!("{error:?}"))?,
            (vec![first_audit, second_audit], receipt)
        );
        Ok(())
    }

    #[test]
    fn audit_reader_rejects_a_non_audit_frame_before_spr1() -> TestResult {
        let (mut writer, mut reader) = UnixStream::pair()?;
        let deadline = Deadline::new(Duration::from_secs(1))?;
        write_frame(&mut writer, &selector_record("SBC1")?, &deadline)
            .map_err(|error| format!("{error:?}"))?;
        writer.shutdown(std::net::Shutdown::Write)?;
        assert_eq!(
            read_audit_and_receipt(&mut reader, &deadline),
            Err(ReceiveFailure::Invalid)
        );
        Ok(())
    }

    #[test]
    fn audit_reader_rejects_aggregate_bytes_over_control_limit() -> TestResult {
        assert_eq!(checked_audit_bytes(0, MAX_AUDIT_BYTES), Ok(MAX_AUDIT_BYTES));
        assert_eq!(
            checked_audit_bytes(MAX_AUDIT_BYTES, 1),
            Err(ReceiveFailure::Invalid)
        );
        assert_eq!(
            checked_audit_bytes(usize::MAX, 1),
            Err(ReceiveFailure::Invalid)
        );

        let (mut writer, mut reader) = UnixStream::pair()?;
        let audit = selector_record_with_payload("SAU1", MAX_AUDIT_BYTES / 2)?;
        let audit_writer = std::thread::spawn(move || -> Result<(), String> {
            let deadline = Deadline::new(Duration::from_secs(5))
                .map_err(|error| format!("audit deadline failed: {error}"))?;
            for _ in 0..2 {
                write_frame(&mut writer, &audit, &deadline)
                    .map_err(|error| format!("audit write failed: {error:?}"))?;
            }
            writer
                .shutdown(std::net::Shutdown::Write)
                .map_err(|error| format!("audit shutdown failed: {error}"))
        });
        let deadline = Deadline::new(Duration::from_secs(5))?;
        assert_eq!(
            read_audit_and_receipt(&mut reader, &deadline),
            Err(ReceiveFailure::Invalid)
        );
        audit_writer.join().map_err(|_| "audit writer panicked")??;
        Ok(())
    }

    #[test]
    fn bounded_response_readers_reject_eof_and_record_overflow() -> TestResult {
        let deadline = Deadline::new(Duration::from_secs(2))?;
        let (writer, mut reader) = UnixStream::pair()?;
        writer.shutdown(std::net::Shutdown::Write)?;
        assert_eq!(
            read_audit_and_receipt(&mut reader, &deadline),
            Err(ReceiveFailure::Incomplete)
        );

        let (mut writer, mut reader) = UnixStream::pair()?;
        let audit = selector_record("SAU1")?;
        let audit_writer = std::thread::spawn(move || -> Result<(), String> {
            let deadline = Deadline::new(Duration::from_secs(5))
                .map_err(|error| format!("audit deadline failed: {error}"))?;
            for _ in 0..=MAX_AUDIT_RECORDS {
                write_frame(&mut writer, &audit, &deadline)
                    .map_err(|error| format!("audit write failed: {error:?}"))?;
            }
            writer
                .shutdown(std::net::Shutdown::Write)
                .map_err(|error| format!("audit shutdown failed: {error}"))
        });
        assert_eq!(
            read_audit_and_receipt(&mut reader, &deadline),
            Err(ReceiveFailure::Invalid)
        );
        audit_writer.join().map_err(|_| "audit writer panicked")??;

        let (writer, mut reader) = UnixStream::pair()?;
        writer.shutdown(std::net::Shutdown::Write)?;
        assert!(matches!(
            read_output_frames(&mut reader, &deadline),
            Err(ReceiveFailure::Incomplete)
        ));
        let (mut writer, mut reader) = UnixStream::pair()?;
        write_frame(&mut writer, &selector_record("SPR1")?, &deadline)
            .map_err(|error| format!("receipt write failed: {error:?}"))?;
        writer.shutdown(std::net::Shutdown::Write)?;
        assert!(matches!(
            read_output_frames(&mut reader, &deadline),
            Err(ReceiveFailure::Invalid)
        ));

        let (mut writer, mut reader) = UnixStream::pair()?;
        writer.write_all(&[0; 4])?;
        writer.shutdown(std::net::Shutdown::Write)?;
        assert_eq!(
            read_audit_and_receipt(&mut reader, &deadline),
            Err(ReceiveFailure::Invalid)
        );

        let (mut writer, mut reader) = UnixStream::pair()?;
        writer.write_all(&[0; 4])?;
        writer.shutdown(std::net::Shutdown::Write)?;
        assert!(matches!(
            read_output_frames(&mut reader, &deadline),
            Err(ReceiveFailure::Invalid)
        ));

        let (mut writer, mut reader) = UnixStream::pair()?;
        write_frame(&mut writer, b"not cbor", &deadline)
            .map_err(|error| format!("malformed frame write failed: {error:?}"))?;
        writer.shutdown(std::net::Shutdown::Write)?;
        assert!(matches!(
            read_output_frames(&mut reader, &deadline),
            Err(ReceiveFailure::Invalid)
        ));
        Ok(())
    }

    #[test]
    fn output_reader_requires_a_terminal_spy1_after_only_bounded_sbc1_frames() -> TestResult {
        let (mut writer, mut reader) = UnixStream::pair()?;
        let deadline = Deadline::new(Duration::from_secs(1))?;
        let result = selector_record("SPY1")?;
        write_frame(&mut writer, &result, &deadline).map_err(|error| format!("{error:?}"))?;
        writer.shutdown(std::net::Shutdown::Write)?;
        let (_, chunks, terminal) =
            read_output_frames(&mut reader, &deadline).map_err(|error| format!("{error:?}"))?;
        assert!(chunks.is_empty());
        assert_eq!(terminal, result);
        Ok(())
    }

    #[test]
    fn authenticated_frames_preserve_exact_record_bytes_and_sau1_order() {
        let frames = AuthenticatedProviderFrames::new(
            b"exact agr1".to_vec(),
            b"exact spr1".to_vec(),
            b"exact spy1".to_vec(),
            vec![b"first sau1".to_vec(), b"second sau1".to_vec()],
        );

        assert_eq!(frames.agr1(), b"exact agr1");
        assert_eq!(frames.spr1(), b"exact spr1");
        assert_eq!(frames.spy1(), b"exact spy1");
        assert_eq!(
            frames.sau1(),
            &[b"first sau1".to_vec(), b"second sau1".to_vec()]
        );
    }

    #[test]
    fn staged_output_keeps_descriptor_bound_to_the_stream() -> TestResult {
        let bytes = b"verified output";
        let descriptor = PayloadDescriptor {
            byte_length: u64::try_from(bytes.len())?,
            digest: payload_digest(PayloadDirection::Output, bytes),
        };
        let mut file = tempfile::NamedTempFile::new()?;
        file.write_all(bytes)?;
        let mut output = StagedProviderOutput::new(file, descriptor.clone());

        let streamed = output.with_reader(|bound_descriptor, reader| {
            let mut streamed = Vec::new();
            reader
                .read_to_end(&mut streamed)
                .map_err(|_| SelectorBoundaryError::Io)?;
            assert_eq!(bound_descriptor, &descriptor);
            Ok(streamed)
        })?;

        assert_eq!(streamed, bytes);
        Ok(())
    }

    #[test]
    fn input_validation_binds_exact_directional_digest_and_length() -> TestResult {
        let input = b"exact input";
        let descriptor = PayloadDescriptor {
            byte_length: u64::try_from(input.len())?,
            digest: payload_digest(PayloadDirection::Input, input),
        };
        assert!(validate_staged_input(&descriptor, &mut std::io::Cursor::new(input)).is_ok());
        assert!(validate_staged_input(&descriptor, &mut std::io::Cursor::new(b"other")).is_err());
        assert!(validate_staged_input(
            &PayloadDescriptor {
                byte_length: descriptor.byte_length + 1,
                digest: descriptor.digest,
            },
            &mut std::io::Cursor::new(input),
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn staged_input_validation_rejects_each_io_boundary() -> TestResult {
        let descriptor = PayloadDescriptor {
            byte_length: 0,
            digest: payload_digest(PayloadDirection::Input, b""),
        };
        for (fail_seek_at, fail_read) in [(Some(1), false), (None, true), (Some(2), false)] {
            let mut input = FaultingReadSeek {
                seek_count: 0,
                fail_seek_at,
                fail_read,
            };
            assert_eq!(
                validate_staged_input(&descriptor, &mut input),
                Err(SelectorBoundaryError::Io)
            );
        }

        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let deadline = Deadline::new(Duration::from_secs(1))?;
        for (fail_seek_at, fail_read) in [(Some(1), false), (None, true)] {
            let (mut stream, _peer) = UnixStream::pair()?;
            let mut input = FaultingReadSeek {
                seek_count: 0,
                fail_seek_at,
                fail_read,
            };
            assert!(matches!(
                write_input(&mut stream, &fixture.request, &mut input, &deadline),
                Err(ReceiveFailure::Incomplete)
            ));
        }

        let (mut stream, peer) = UnixStream::pair()?;
        drop(peer);
        assert!(matches!(
            write_input(
                &mut stream,
                &fixture.request,
                &mut std::io::Cursor::new(b"input"),
                &deadline,
            ),
            Err(ReceiveFailure::Incomplete)
        ));
        Ok(())
    }

    #[test]
    fn endpoint_validation_closes_path_owner_mode_and_identity() -> TestResult {
        assert!(!root_owned_ancestors(Path::new("provider.sock")));
        assert!(root_owned_ancestors(Path::new("/provider.sock")));
        assert!(endpoint_metadata(Path::new("/missing-provider.sock"), None, ROOT_UID).is_err());
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("provider.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let metadata = std::fs::symlink_metadata(&path)?;
        assert!(endpoint_metadata(&path, None, metadata.uid()).is_ok());
        let endpoint = SelectedProviderEndpoint::from_validated_path(&path, metadata.uid())?;
        assert_eq!(endpoint.path, path);
        assert_eq!(endpoint.device, metadata.dev());
        assert_eq!(endpoint.inode, metadata.ino());
        assert_eq!(endpoint.owner, metadata.uid());
        let control_path = directory.path().join("control.sock");
        let _control_listener = UnixListener::bind(&control_path)?;
        std::fs::set_permissions(&control_path, std::fs::Permissions::from_mode(0o600))?;
        let (execute, control) = SelectedProviderEndpoint::from_paths_with_validation(
            &path,
            &control_path,
            metadata.uid(),
            Ok,
        )?;
        assert_eq!(execute.path, path);
        assert_eq!(control.path, control_path);
        let transport = ProviderTransport::from_selected_endpoints(Ok((execute, control)))?;
        assert_eq!(transport.execute_endpoint.path, path);
        assert_eq!(transport.control_endpoint.path, control_path);
        assert!(ProviderTransport::from_selected_endpoints(Err(
            SelectorBoundaryError::ArtifactInvalid
        ))
        .is_err());
        assert!(SelectedProviderEndpoint::from_paths_with_validation(
            &path,
            &control_path,
            metadata.uid(),
            |_| Err(SelectorBoundaryError::ArtifactInvalid),
        )
        .is_err());
        assert!(SelectedProviderEndpoint::from_paths_with_validation(
            &path,
            &control_path,
            metadata.uid(),
            |candidate| {
                (candidate != control_path)
                    .then_some(candidate)
                    .ok_or(SelectorBoundaryError::ArtifactInvalid)
            },
        )
        .is_err());
        let missing = directory.path().join("missing.sock");
        assert!(
            SelectedProviderEndpoint::from_paths(&missing, &control_path, metadata.uid()).is_err()
        );
        assert!(SelectedProviderEndpoint::from_paths(&path, &missing, metadata.uid()).is_err());
        assert!(validate_connected_endpoint(
            (metadata.dev(), metadata.ino()),
            (metadata.dev(), metadata.ino()),
            metadata.uid(),
            metadata.uid(),
        )
        .is_ok());
        assert!(validate_connected_endpoint(
            (metadata.dev(), metadata.ino()),
            (metadata.dev(), metadata.ino() ^ 1),
            metadata.uid(),
            metadata.uid(),
        )
        .is_err());
        assert!(validate_connected_endpoint(
            (metadata.dev(), metadata.ino()),
            (metadata.dev(), metadata.ino()),
            metadata.uid() ^ 1,
            metadata.uid(),
        )
        .is_err());
        assert!(endpoint_metadata(&path, None, metadata.uid() ^ 1).is_err());
        assert!(endpoint_metadata(
            &path,
            Some((metadata.dev(), metadata.ino() ^ 1)),
            metadata.uid()
        )
        .is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;
        assert!(endpoint_metadata(&path, None, metadata.uid()).is_err());
        Ok(())
    }

    #[test]
    fn authenticated_agr1_keeps_its_digest_when_the_sole_replay_is_incomplete() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let deadline = Deadline::new(Duration::from_secs(1))?;
        let (mut provider, mut root) = UnixStream::pair()?;
        write_frame(&mut provider, &fixture.agr1, &deadline)
            .map_err(|error| format!("AGR1 write failed: {error:?}"))?;
        provider.shutdown(std::net::Shutdown::Write)?;
        let mut retained_grant = None;
        assert!(matches!(
            read_response(
                &mut root,
                &fixture.provider,
                &fixture.commitment,
                &fixture.request,
                &deadline,
                &mut retained_grant,
            ),
            Err(ReceiveFailure::Incomplete)
        ));
        let (provider, mut root) = UnixStream::pair()?;
        provider.shutdown(std::net::Shutdown::Write)?;
        assert!(matches!(
            read_response(
                &mut root,
                &fixture.provider,
                &fixture.commitment,
                &fixture.request,
                &deadline,
                &mut retained_grant,
            ),
            Err(ReceiveFailure::Incomplete)
        ));
        let grant = fixture.provider.authenticate_selector_grant(
            &fixture.agr1,
            &fixture.request,
            &fixture.commitment,
        )?;
        assert!(matches!(
            classify_receive_failure(
                retained_grant.as_ref(),
                PostAdmissionProviderFailure::TerminalUnavailable,
            ),
            ProviderTransportError::AfterAdmission {
                agr1_digest,
                failure: PostAdmissionProviderFailure::TerminalUnavailable,
            } if agr1_digest == grant.grant_digest()
        ));
        Ok(())
    }

    #[test]
    fn retained_grant_is_write_once_and_rejects_replay_substitution() -> TestResult {
        let mut retained = None;
        retain_authenticated_grant(&mut retained, b"first".to_vec(), [1; 32]);
        retain_authenticated_grant(&mut retained, b"second".to_vec(), [2; 32]);
        let retained = retained.ok_or("grant was not retained")?;
        assert_eq!(retained.bytes, b"first");
        assert_eq!(retained.digest, [1; 32]);
        assert!(verify_retained_grant(Some(&retained), b"first").is_ok());
        assert_eq!(
            verify_retained_grant(Some(&retained), b"second"),
            Err(ReceiveFailure::Invalid)
        );
        Ok(())
    }

    #[test]
    fn malformed_evidence_after_authenticated_agr1_is_phase_two() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let deadline = Deadline::new(Duration::from_secs(1))?;
        let (mut provider, mut root) = UnixStream::pair()?;
        write_frame(&mut provider, &fixture.agr1, &deadline)
            .map_err(|error| format!("AGR1 write failed: {error:?}"))?;
        write_frame(&mut provider, b"malformed terminal evidence", &deadline)
            .map_err(|error| format!("malformed frame write failed: {error:?}"))?;
        provider.shutdown(std::net::Shutdown::Write)?;
        let mut retained_grant = None;
        assert!(matches!(
            read_response(
                &mut root,
                &fixture.provider,
                &fixture.commitment,
                &fixture.request,
                &deadline,
                &mut retained_grant,
            ),
            Err(ReceiveFailure::Invalid)
        ));
        let grant = fixture.provider.authenticate_selector_grant(
            &fixture.agr1,
            &fixture.request,
            &fixture.commitment,
        )?;
        assert!(matches!(
            classify_receive_failure(
                retained_grant.as_ref(),
                PostAdmissionProviderFailure::EvidenceInvalid,
            ),
            ProviderTransportError::AfterAdmission {
                agr1_digest,
                failure: PostAdmissionProviderFailure::EvidenceInvalid,
            } if agr1_digest == grant.grant_digest()
        ));
        Ok(())
    }

    #[test]
    fn response_authentication_rejects_each_malformed_evidence_stage() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let malformed_cases = vec![
            vec![selector_record("AGR1")?],
            vec![fixture.agr1.clone(), b"malformed audit".to_vec()],
            vec![fixture.agr1.clone(), selector_record("SPR1")?],
            std::iter::once(fixture.agr1.clone())
                .chain(fixture.sau1.clone())
                .chain([fixture.spr1.clone(), selector_record("SBC1")?])
                .collect(),
            std::iter::once(fixture.agr1.clone())
                .chain(fixture.sau1.clone())
                .chain([
                    fixture.spr1.clone(),
                    fixture.output_chunk.clone(),
                    selector_record("SPY1")?,
                ])
                .collect(),
            std::iter::once(fixture.agr1.clone())
                .chain(fixture.sau1.clone())
                .chain([
                    fixture.spr1.clone(),
                    fixture.output_chunk.clone(),
                    fixture.spy1.clone(),
                    selector_record("EXTRA")?,
                ])
                .collect(),
        ];
        for frames in malformed_cases {
            let deadline = Deadline::new(Duration::from_secs(2))?;
            let (mut provider, mut root) = UnixStream::pair()?;
            for frame in frames {
                write_frame(&mut provider, &frame, &deadline)
                    .map_err(|error| format!("evidence write failed: {error:?}"))?;
            }
            provider.shutdown(std::net::Shutdown::Write)?;
            let mut retained_grant = None;
            assert!(matches!(
                read_response(
                    &mut root,
                    &fixture.provider,
                    &fixture.commitment,
                    &fixture.request,
                    &deadline,
                    &mut retained_grant,
                ),
                Err(ReceiveFailure::Invalid)
            ));
        }
        Ok(())
    }

    #[test]
    fn complete_authenticated_response_releases_only_verified_output() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let deadline = Deadline::new(Duration::from_secs(2))?;
        let (mut provider, mut root) = UnixStream::pair()?;
        for frame in std::iter::once(&fixture.agr1)
            .chain(fixture.sau1.iter())
            .chain([&fixture.spr1, &fixture.output_chunk, &fixture.spy1])
        {
            write_frame(&mut provider, frame, &deadline)
                .map_err(|error| format!("provider frame write failed: {error:?}"))?;
        }
        provider.shutdown(std::net::Shutdown::Write)?;

        let mut retained_grant = None;
        let terminal = read_response(
            &mut root,
            &fixture.provider,
            &fixture.commitment,
            &fixture.request,
            &deadline,
            &mut retained_grant,
        )
        .map_err(|error| format!("provider response failed: {error:?}"))?;
        let AuthenticatedProviderTerminal::Execution(mut execution) = terminal else {
            return Err("expected authenticated execution".into());
        };
        assert_eq!(execution.agr1_bytes(), fixture.agr1);
        assert_eq!(execution.spr1_bytes(), fixture.spr1);
        assert_eq!(execution.spy1_bytes(), fixture.spy1);
        assert_eq!(execution.sau1_frames(), fixture.sau1);
        let grant =
            crate::sandbox_provider_protocol::AdmissionGrant::from_canonical_cbor(&fixture.agr1)?;
        assert_eq!(execution.agr1_digest(), grant.grant_digest());
        let output = execution
            .with_verified_output(|descriptor, reader| {
                let mut bytes = Vec::new();
                reader
                    .read_to_end(&mut bytes)
                    .map_err(|_| SelectorBoundaryError::Io)?;
                assert_eq!(descriptor.byte_length, bytes.len() as u64);
                Ok(bytes)
            })?
            .ok_or("completed response omitted output")?;
        assert_eq!(output, b"output");
        assert!(retained_grant.is_some());
        Ok(())
    }

    #[test]
    fn complete_authenticated_error_is_returned_without_admission_evidence() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let deadline = Deadline::new(Duration::from_secs(2))?;
        let (mut provider, mut root) = UnixStream::pair()?;
        write_frame(&mut provider, &fixture.spe1, &deadline)
            .map_err(|error| format!("provider error write failed: {error:?}"))?;
        provider.shutdown(std::net::Shutdown::Write)?;

        let mut retained_grant = None;
        let terminal = read_response(
            &mut root,
            &fixture.provider,
            &fixture.commitment,
            &fixture.request,
            &deadline,
            &mut retained_grant,
        )
        .map_err(|error| format!("provider error response failed: {error:?}"))?;
        let AuthenticatedProviderTerminal::Error(error) = terminal else {
            return Err("expected authenticated provider error".into());
        };
        assert_eq!(error, fixture.spe1);
        assert!(retained_grant.is_none());
        Ok(())
    }

    #[test]
    fn non_output_terminal_does_not_release_a_staging_file() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        assert!(stage_output(
            tempfile::NamedTempFile::new()?,
            Vec::new(),
            &fixture.request,
            &fixture.non_output_result,
        )
        .map_err(|failure| format!("non-output staging failed: {failure:?}"))?
        .is_none());
        let chunk = SandboxPayloadChunk::from_canonical_cbor(&fixture.output_chunk)?;
        assert!(matches!(
            stage_output(
                tempfile::NamedTempFile::new()?,
                vec![ChunkMeta::from(&chunk)],
                &fixture.request,
                &fixture.non_output_result,
            ),
            Err(ReceiveFailure::Invalid)
        ));
        Ok(())
    }

    #[test]
    fn selected_endpoint_returns_an_authenticated_pre_admission_error() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("provider.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        let expected_spx1 = fixture.spx1.clone();
        let error = fixture.spe1.clone();
        let provider = std::thread::spawn(move || -> Result<(), String> {
            let (mut stream, _) = listener
                .accept()
                .map_err(|failure| format!("provider accept failed: {failure}"))?;
            let deadline = Deadline::new(Duration::from_secs(5))
                .map_err(|failure| format!("provider deadline failed: {failure}"))?;
            read_expected_attempt(&mut stream, &expected_spx1, &deadline)?;
            write_frame(&mut stream, &error, &deadline)
                .map_err(|failure| format!("provider error write failed: {failure:?}"))?;
            stream
                .shutdown(std::net::Shutdown::Write)
                .map_err(|failure| format!("provider shutdown failed: {failure}"))
        });

        let terminal = transport
            .execute(
                &fixture.provider,
                &fixture.commitment,
                &fixture.evaluation,
                &fixture.spx1,
                b"input",
                Duration::from_secs(5),
            )
            .map_err(|failure| format!("provider execution failed: {failure:?}"))?;
        let AuthenticatedProviderTerminal::Error(error) = terminal else {
            return Err("expected authenticated provider error".into());
        };
        assert_eq!(error, fixture.spe1);
        provider.join().map_err(|_| "provider thread panicked")??;
        Ok(())
    }

    #[test]
    fn selected_endpoint_executes_the_complete_authenticated_exchange() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("provider.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        let expected_spx1 = fixture.spx1.clone();
        let response_frames = std::iter::once(fixture.agr1.clone())
            .chain(fixture.sau1.clone())
            .chain([
                fixture.spr1.clone(),
                fixture.output_chunk.clone(),
                fixture.spy1.clone(),
            ])
            .collect::<Vec<_>>();
        let provider = std::thread::spawn(move || -> Result<(), String> {
            let (mut stream, _) = listener
                .accept()
                .map_err(|error| format!("provider accept failed: {error}"))?;
            let deadline = Deadline::new(Duration::from_secs(5))
                .map_err(|error| format!("provider deadline failed: {error}"))?;
            read_expected_attempt(&mut stream, &expected_spx1, &deadline)?;
            let mut responses = response_frames.into_iter();
            let grant = responses.next().ok_or("missing grant")?;
            write_frame(&mut stream, &grant, &deadline)
                .map_err(|error| format!("grant write failed: {error:?}"))?;
            read_expected_input(&mut stream, &deadline)?;
            for frame in responses {
                write_frame(&mut stream, &frame, &deadline)
                    .map_err(|error| format!("response write failed: {error:?}"))?;
            }
            stream
                .shutdown(std::net::Shutdown::Write)
                .map_err(|error| format!("provider shutdown failed: {error}"))
        });

        let terminal = transport
            .execute(
                &fixture.provider,
                &fixture.commitment,
                &fixture.evaluation,
                &fixture.spx1,
                b"input",
                Duration::from_secs(5),
            )
            .map_err(|error| format!("provider execution failed: {error:?}"))?;
        let AuthenticatedProviderTerminal::Execution(mut execution) = terminal else {
            return Err("expected authenticated execution".into());
        };
        let output = execution
            .with_verified_output(|_, reader| {
                let mut bytes = Vec::new();
                reader
                    .read_to_end(&mut bytes)
                    .map_err(|_| SelectorBoundaryError::Io)?;
                Ok(bytes)
            })?
            .ok_or("authenticated output missing")?;
        assert_eq!(output, b"output");
        // The digests the selector recomputes the reconciliation tuple from
        // are the authenticated records' own self-digests.
        let grant = fixture.provider.authenticate_selector_grant(
            &fixture.agr1,
            &fixture.request,
            &fixture.commitment,
        )?;
        let accepted = execution.accepted_evidence([5; 16]);
        assert_eq!(accepted.attempt_id, [5; 16]);
        assert_eq!(accepted.agr1_digest, grant.grant_digest());
        assert_eq!(
            accepted.terminal_spy1_digest,
            crate::sandbox_provider_protocol::SandboxProviderResult::from_canonical_cbor(
                &fixture.spy1
            )?
            .result_digest()
        );
        let last_sau1 = fixture.sau1.last().ok_or("no SAU1")?;
        let Value::Array(wrapper) = ciborium::from_reader::<Value, _>(last_sau1.as_slice())? else {
            return Err("SAU1 wrapper is not an array".into());
        };
        let Some(Value::Bytes(digest)) = wrapper.get(1) else {
            return Err("SAU1 digest missing".into());
        };
        assert_eq!(accepted.final_sau1_digest.as_slice(), digest.as_slice());
        assert_ne!(accepted.final_sau1_digest, [0; 32]);
        provider.join().map_err(|_| "provider thread panicked")??;
        Ok(())
    }

    #[test]
    fn selected_endpoint_replays_once_after_an_authenticated_interruption() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("provider.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        let expected_spx1 = fixture.spx1.clone();
        let agr1 = fixture.agr1.clone();
        let response_frames = fixture
            .sau1
            .clone()
            .into_iter()
            .chain([
                fixture.spr1.clone(),
                fixture.output_chunk.clone(),
                fixture.spy1.clone(),
            ])
            .collect::<Vec<_>>();
        let provider = std::thread::spawn(move || -> Result<(), String> {
            let deadline = Deadline::new(Duration::from_secs(5))
                .map_err(|error| format!("provider deadline failed: {error}"))?;
            let (mut first, _) = listener
                .accept()
                .map_err(|error| format!("first provider accept failed: {error}"))?;
            read_expected_attempt(&mut first, &expected_spx1, &deadline)?;
            write_frame(&mut first, &agr1, &deadline)
                .map_err(|error| format!("first AGR1 write failed: {error:?}"))?;
            read_expected_input(&mut first, &deadline)?;
            drop(first);

            let (mut replay, _) = listener
                .accept()
                .map_err(|error| format!("replay provider accept failed: {error}"))?;
            read_expected_attempt(&mut replay, &expected_spx1, &deadline)?;
            write_frame(&mut replay, &agr1, &deadline)
                .map_err(|error| format!("replay AGR1 write failed: {error:?}"))?;
            read_expected_input(&mut replay, &deadline)?;
            for frame in response_frames {
                write_frame(&mut replay, &frame, &deadline)
                    .map_err(|error| format!("replay response write failed: {error:?}"))?;
            }
            replay
                .shutdown(std::net::Shutdown::Write)
                .map_err(|error| format!("provider shutdown failed: {error}"))
        });

        assert!(matches!(
            transport.execute(
                &fixture.provider,
                &fixture.commitment,
                &fixture.evaluation,
                &fixture.spx1,
                b"input",
                Duration::from_secs(5),
            ),
            Ok(AuthenticatedProviderTerminal::Execution(_))
        ));
        provider.join().map_err(|_| "provider thread panicked")??;
        Ok(())
    }

    struct DenyRetryAdmission {
        begin_calls: usize,
        entry_active: bool,
        completed_entries: usize,
    }

    impl ProviderRequestAdmission for DenyRetryAdmission {
        fn begin(&mut self) -> Result<(), ProviderTransportError> {
            self.begin_calls += 1;
            if self.begin_calls == 2 {
                return Err(ProviderTransportError::BeforeAdmission);
            }
            self.entry_active = true;
            Ok(())
        }

        fn entered(&mut self) {
            if self.entry_active {
                self.entry_active = false;
                self.completed_entries += 1;
            }
        }
    }

    #[test]
    fn retry_rechecks_provider_request_admission_before_reconnecting() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("provider.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        let expected_spx1 = fixture.spx1.clone();
        let provider = std::thread::spawn(move || -> Result<(), String> {
            let deadline = Deadline::new(Duration::from_secs(5))
                .map_err(|error| format!("provider deadline failed: {error}"))?;
            let (mut first, _) = listener
                .accept()
                .map_err(|error| format!("provider accept failed: {error}"))?;
            read_expected_attempt(&mut first, &expected_spx1, &deadline)?;
            Ok(())
        });
        let mut admission = DenyRetryAdmission {
            begin_calls: 0,
            entry_active: false,
            completed_entries: 0,
        };
        let result = transport.execute_staged(
            &fixture.provider,
            &fixture.commitment,
            &fixture.evaluation,
            &fixture.spx1,
            &mut std::io::Cursor::new(b"input"),
            Duration::from_secs(5),
            &mut admission,
        );
        assert!(matches!(
            result,
            Err(ProviderTransportError::BeforeAdmission)
        ));
        assert_eq!(admission.begin_calls, 2);
        assert_eq!(admission.completed_entries, 1);
        assert!(!admission.entry_active);
        provider.join().map_err(|_| "provider thread panicked")??;
        Ok(())
    }

    #[test]
    fn selected_endpoint_classifies_invalid_pre_admission_evidence() -> TestResult {
        for magic in ["AGR1", "SPY1", "UNEXPECTED"] {
            let fixture =
                crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
            // A signed Completed terminal still cannot stand in for the grant
            // and its complete admitted response/evidence sequence.
            let response = if magic == "SPY1" {
                fixture.spy1
            } else {
                selector_record(magic)?
            };
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("provider.sock");
            let listener = std::os::unix::net::UnixListener::bind(&path)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            let transport = ProviderTransport::from_path_for_test(&path)?;
            let expected_spx1 = fixture.spx1.clone();
            let provider = std::thread::spawn(move || -> Result<(), String> {
                let (mut stream, _) = listener
                    .accept()
                    .map_err(|error| format!("provider accept failed: {error}"))?;
                let deadline = Deadline::new(Duration::from_secs(5))
                    .map_err(|error| format!("provider deadline failed: {error}"))?;
                read_expected_attempt(&mut stream, &expected_spx1, &deadline)?;
                write_frame(&mut stream, &response, &deadline)
                    .map_err(|error| format!("invalid initial response write failed: {error:?}"))?;
                stream
                    .shutdown(std::net::Shutdown::Write)
                    .map_err(|error| format!("provider shutdown failed: {error}"))
            });

            let mut admission = DenyRetryAdmission {
                begin_calls: 0,
                entry_active: false,
                completed_entries: 0,
            };
            assert!(matches!(
                transport.execute_staged(
                    &fixture.provider,
                    &fixture.commitment,
                    &fixture.evaluation,
                    &fixture.spx1,
                    &mut std::io::Cursor::new(b"input"),
                    Duration::from_secs(5),
                    &mut admission,
                ),
                Err(ProviderTransportError::BeforeAdmission)
            ));
            assert_eq!(admission.begin_calls, 1);
            assert_eq!(admission.completed_entries, 1);
            assert!(!admission.entry_active);
            provider.join().map_err(|_| "provider thread panicked")??;
        }
        Ok(())
    }

    #[test]
    fn selected_endpoint_retains_grant_when_both_terminal_attempts_end() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("provider.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        let expected_spx1 = fixture.spx1.clone();
        let grant_frame = fixture.agr1.clone();
        let provider = std::thread::spawn(move || -> Result<(), String> {
            let deadline = Deadline::new(Duration::from_secs(5))
                .map_err(|error| format!("provider deadline failed: {error}"))?;
            for _ in 0..2 {
                let (mut stream, _) = listener
                    .accept()
                    .map_err(|error| format!("provider accept failed: {error}"))?;
                read_expected_attempt(&mut stream, &expected_spx1, &deadline)?;
                write_frame(&mut stream, &grant_frame, &deadline)
                    .map_err(|error| format!("AGR1 write failed: {error:?}"))?;
                read_expected_input(&mut stream, &deadline)?;
                stream
                    .shutdown(std::net::Shutdown::Write)
                    .map_err(|error| format!("provider shutdown failed: {error}"))?;
            }
            Ok(())
        });

        let grant = fixture.provider.authenticate_selector_grant(
            &fixture.agr1,
            &fixture.request,
            &fixture.commitment,
        )?;
        assert!(matches!(
            transport.execute(
                &fixture.provider,
                &fixture.commitment,
                &fixture.evaluation,
                &fixture.spx1,
                b"input",
                Duration::from_secs(5),
            ),
            Err(ProviderTransportError::AfterAdmission {
                agr1_digest,
                failure: PostAdmissionProviderFailure::TerminalUnavailable,
            }) if agr1_digest == grant.grant_digest()
        ));
        provider.join().map_err(|_| "provider thread panicked")??;
        Ok(())
    }

    #[test]
    fn selected_endpoint_rejects_invalid_evidence_on_the_recovery_attempt() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("provider.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        let expected_spx1 = fixture.spx1.clone();
        let provider = std::thread::spawn(move || -> Result<(), String> {
            let deadline = Deadline::new(Duration::from_secs(5))
                .map_err(|error| format!("provider deadline failed: {error}"))?;
            let (mut first, _) = listener
                .accept()
                .map_err(|error| format!("first provider accept failed: {error}"))?;
            read_expected_attempt(&mut first, &expected_spx1, &deadline)?;
            drop(first);

            let (mut recovery, _) = listener
                .accept()
                .map_err(|error| format!("recovery provider accept failed: {error}"))?;
            read_expected_attempt(&mut recovery, &expected_spx1, &deadline)?;
            write_frame(
                &mut recovery,
                &selector_record("AGR1").map_err(|error| error.to_string())?,
                &deadline,
            )
            .map_err(|error| format!("invalid recovery AGR1 write failed: {error:?}"))?;
            recovery
                .shutdown(std::net::Shutdown::Write)
                .map_err(|error| format!("provider shutdown failed: {error}"))
        });

        assert!(matches!(
            transport.execute(
                &fixture.provider,
                &fixture.commitment,
                &fixture.evaluation,
                &fixture.spx1,
                b"input",
                Duration::from_secs(5),
            ),
            Err(ProviderTransportError::BeforeAdmission)
        ));
        provider.join().map_err(|_| "provider thread panicked")??;
        Ok(())
    }

    #[test]
    fn execute_rejects_invalid_requests_inputs_and_deadlines_before_connecting() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("provider.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        let mut foreign_evaluation = fixture.evaluation.clone();
        foreign_evaluation.request_digest[0] ^= 1;
        let mut invalid_evaluation = fixture.evaluation.clone();
        invalid_evaluation.implementation.implementation_id.clear();
        for result in [
            transport.execute(
                &fixture.provider,
                &fixture.commitment,
                &foreign_evaluation,
                &fixture.spx1,
                b"input",
                Duration::from_secs(1),
            ),
            transport.execute(
                &fixture.provider,
                &fixture.commitment,
                &invalid_evaluation,
                &fixture.spx1,
                b"input",
                Duration::from_secs(1),
            ),
            transport.execute(
                &fixture.provider,
                &fixture.commitment,
                &fixture.evaluation,
                b"not SPX1",
                b"input",
                Duration::from_secs(1),
            ),
            transport.execute(
                &fixture.provider,
                &fixture.commitment,
                &fixture.evaluation,
                &fixture.spx1,
                b"substituted input",
                Duration::from_secs(1),
            ),
            transport.execute(
                &fixture.provider,
                &fixture.commitment,
                &fixture.evaluation,
                &fixture.spx1,
                b"input",
                Duration::MAX,
            ),
        ] {
            assert!(matches!(
                result,
                Err(ProviderTransportError::BeforeAdmission)
            ));
        }
        Ok(())
    }

    #[test]
    fn input_writer_emits_the_exact_parent_bound_chunks() -> TestResult {
        // ADR-069 fixes the wire chunk size independently of the writer constant.
        const WIRE_CHUNK_BYTES: usize = 1_048_576;
        let mut multiple_chunks = vec![b'a'; WIRE_CHUNK_BYTES];
        multiple_chunks.extend_from_slice(b"final chunk");
        for input in [b"input".to_vec(), multiple_chunks] {
            let fixture =
                crate::selector_transport_test_fixture::authenticated_transport_fixture_with_input(
                    &input,
                )?;
            validate_staged_input(
                &fixture.request.adapter_input,
                &mut std::io::Cursor::new(&input),
            )?;
            let deadline = Deadline::new(Duration::from_secs(5))?;
            let read_deadline = Deadline::new(Duration::from_secs(5))?;
            let (mut root, mut provider) = UnixStream::pair()?;
            let (send, received) = std::sync::mpsc::sync_channel(1);
            let reader = std::thread::spawn(move || {
                let result = (|| -> Result<Vec<Vec<u8>>, String> {
                    let mut frames = Vec::new();
                    while let Some(frame) = read_frame(&mut provider, &read_deadline)
                        .map_err(|error| format!("input read failed: {error:?}"))?
                    {
                        frames.push(frame);
                    }
                    Ok(frames)
                })();
                drop(send.send(result));
            });
            write_input(
                &mut root,
                &fixture.request,
                &mut std::io::Cursor::new(&input),
                &deadline,
            )
            .map_err(|error| format!("input write failed: {error:?}"))?;
            root.shutdown(std::net::Shutdown::Write)?;

            // Receive the completed, deadline-bounded I/O before joining the reader.
            let frames = received.recv_timeout(Duration::from_secs(5))??;
            reader.join().map_err(|_| "input reader thread panicked")?;
            assert_eq!(frames.len(), input.len().div_ceil(WIRE_CHUNK_BYTES));
            for (index, (bytes, expected)) in frames
                .iter()
                .zip(input.chunks(WIRE_CHUNK_BYTES))
                .enumerate()
            {
                let chunk = SandboxPayloadChunk::from_canonical_cbor(bytes)?;
                assert_eq!(chunk.parent_digest, fixture.request.request_digest);
                assert_eq!(chunk.request_id, fixture.request.request.request_id);
                assert_eq!(chunk.attempt_id, fixture.request.attempt_id);
                assert_eq!(chunk.direction, PayloadDirection::Input);
                assert_eq!(chunk.index, u64::try_from(index)?);
                assert_eq!(chunk.offset, u64::try_from(index * WIRE_CHUNK_BYTES)?);
                assert_eq!(chunk.bytes, expected);
            }
        }
        Ok(())
    }

    fn read_expected_attempt(
        stream: &mut UnixStream,
        expected_spx1: &[u8],
        deadline: &Deadline,
    ) -> Result<(), String> {
        let evaluation = read_frame(stream, deadline)
            .map_err(|error| format!("EVR1 read failed: {error:?}"))?
            .ok_or("EVR1 frame missing")?;
        let evaluation =
            crate::evaluator_protocol::EvaluationRequest::from_canonical_cbor(&evaluation)
                .map_err(|error| error.to_string())?;
        let spx1 = read_frame(stream, deadline)
            .map_err(|error| format!("SPX1 read failed: {error:?}"))?
            .ok_or("SPX1 frame missing")?;
        if spx1 != expected_spx1 {
            return Err("SPX1 bytes changed in transport".to_owned());
        }
        let request =
            SandboxExecuteRequest::from_canonical_cbor(&spx1).map_err(|error| error.to_string())?;
        if request.authority.evr1_digest != evaluation.request_digest {
            return Err("EVR1 source changed".to_owned());
        }
        Ok(())
    }

    fn read_expected_input(stream: &mut UnixStream, deadline: &Deadline) -> Result<(), String> {
        let input = read_frame(stream, deadline)
            .map_err(|error| format!("input read failed: {error:?}"))?
            .ok_or("input frame missing")?;
        let input =
            SandboxPayloadChunk::from_canonical_cbor(&input).map_err(|error| error.to_string())?;
        if input.bytes != b"input" {
            return Err("input bytes changed".to_owned());
        }
        if read_frame(stream, deadline)
            .map_err(|error| format!("input EOF failed: {error:?}"))?
            .is_some()
        {
            return Err("extra input frame".to_owned());
        }
        Ok(())
    }

    #[test]
    fn response_dispatch_rejects_unadmitted_and_unknown_terminal_frames() -> TestResult {
        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let deadline = Deadline::new(Duration::from_secs(1))?;
        for first in [selector_record("SPY1")?, selector_record("UNKNOWN")?] {
            let (mut provider, mut root) = UnixStream::pair()?;
            write_frame(&mut provider, &first, &deadline)
                .map_err(|error| format!("terminal write failed: {error:?}"))?;
            provider.shutdown(std::net::Shutdown::Write)?;
            let mut retained_grant = None;
            assert!(matches!(
                read_response(
                    &mut root,
                    &fixture.provider,
                    &fixture.commitment,
                    &fixture.request,
                    &deadline,
                    &mut retained_grant,
                ),
                Err(ReceiveFailure::Invalid)
            ));
        }
        assert_eq!(
            classify_receive_failure(None, PostAdmissionProviderFailure::EvidenceInvalid),
            ProviderTransportError::BeforeAdmission
        );

        let (mut provider, mut root) = UnixStream::pair()?;
        write_frame(&mut provider, &selector_record("SPE1")?, &deadline)
            .map_err(|error| format!("error write failed: {error:?}"))?;
        provider.shutdown(std::net::Shutdown::Write)?;
        let mut retained_grant = Some(RetainedGrant {
            bytes: fixture.agr1.clone(),
            digest: [4; 32],
        });
        assert!(matches!(
            read_response(
                &mut root,
                &fixture.provider,
                &fixture.commitment,
                &fixture.request,
                &deadline,
                &mut retained_grant,
            ),
            Err(ReceiveFailure::Invalid)
        ));
        Ok(())
    }

    #[test]
    fn framing_helpers_reject_closed_shapes_and_expired_deadlines() -> TestResult {
        struct DenyInitialAdmission;

        impl ProviderRequestAdmission for DenyInitialAdmission {
            fn begin(&mut self) -> Result<(), ProviderTransportError> {
                Err(ProviderTransportError::BeforeAdmission)
            }

            fn entered(&mut self) {}
        }

        assert_eq!(
            require_root_owned_endpoint(Path::new("relative.sock")),
            Err(SelectorBoundaryError::ArtifactInvalid)
        );
        assert_eq!(record_magic(&[0xff]), Err(ReceiveFailure::Invalid));
        for value in [
            Value::Null,
            Value::Array(Vec::new()),
            Value::Array(vec![Value::Null]),
            Value::Array(vec![Value::Array(Vec::new())]),
            Value::Array(vec![Value::Array(vec![Value::Null])]),
        ] {
            let encoded =
                encode_value(&value).map_err(|error| format!("encode failed: {error:?}"))?;
            assert_eq!(record_magic(&encoded), Err(ReceiveFailure::Invalid));
        }
        assert_eq!(
            encode_input_chunk(
                &crate::selector_transport_test_fixture::authenticated_transport_fixture()?.request,
                u64::MAX,
                b"x",
            ),
            Err(ReceiveFailure::Invalid)
        );
        let expired = Deadline::new(Duration::ZERO)?;
        assert_eq!(expired.remaining(), Err(ReceiveFailure::Incomplete));
        let (stream, _) = UnixStream::pair()?;
        assert_eq!(expired.set_read(&stream), Err(ReceiveFailure::Incomplete));
        assert_eq!(expired.set_write(&stream), Err(ReceiveFailure::Incomplete));
        let (mut stream, _) = UnixStream::pair()?;
        let mut expired_stream = DeadlineStream {
            stream: &mut stream,
            deadline: &expired,
        };
        assert_eq!(
            expired_stream.read(&mut [0]).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::TimedOut)
        );
        assert_eq!(
            expired_stream.write(&[0]).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::TimedOut)
        );
        let deadline = Deadline::new(Duration::from_secs(1))?;
        let mut live_stream = DeadlineStream {
            stream: &mut stream,
            deadline: &deadline,
        };
        live_stream.flush()?;

        let fixture = crate::selector_transport_test_fixture::authenticated_transport_fixture()?;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("provider.sock");
        let _listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let transport = ProviderTransport::from_path_for_test(&path)?;
        assert!(matches!(
            transport.execute_staged(
                &fixture.provider,
                &fixture.commitment,
                &fixture.evaluation,
                &fixture.spx1,
                &mut std::io::Cursor::new(b"input"),
                Duration::from_secs(1),
                &mut DenyInitialAdmission,
            ),
            Err(ProviderTransportError::BeforeAdmission)
        ));
        assert_eq!(
            wait_for_connection(&UnixStream::pair()?.0, Duration::MAX),
            Err(rustix::io::Errno::INVAL)
        );
        assert!(wait_for_connection(&UnixStream::pair()?.0, Duration::from_secs(1)).is_ok());
        Ok(())
    }

    fn selector_record(magic: &str) -> TestResult<Vec<u8>> {
        selector_record_with_payload(magic, 1)
    }

    fn selector_record_with_payload(magic: &str, payload_bytes: usize) -> TestResult<Vec<u8>> {
        let unsigned = Value::Array(vec![Value::Text(magic.to_owned())]);
        encode_value(&Value::Array(vec![
            unsigned,
            Value::Bytes(vec![1; payload_bytes]),
        ]))
        .map_err(|error| format!("{error:?}").into())
    }
}
