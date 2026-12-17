//! The guest test client's view of the selector provider transport.
//!
//! Compiled only with the `test-support` feature. It wraps the one selector
//! transport (execute, status via SDQ1, SCQ1 and SRQ1) without a second protocol
//! implementation: the endpoint stays root-owned and every connection must
//! come from the named provider process (ADR-069 R11 §5.0 step 8).
//!
//! [`GuestExecuteError`], [`GuestRefusal`] and [`GuestControlError`] mirror the
//! crate-private transport enums by design: the transport types stay private,
//! and only this feature exposes their closed classes.

use std::fmt::Write as _;
use std::io::{Read, Seek};
use std::num::NonZeroU64;
use std::path::Path;
use std::time::{Duration, Instant};

use super::{
    process_start_time_ticks, provider_transport, require_root_owned_endpoint,
    AuthenticatedProviderExecution, AuthenticatedProviderTerminal, PostAdmissionProviderFailure,
    ProviderControlError, ProviderControlRefusal, ProviderRequestAdmission, ProviderTransport,
    ProviderTransportError, SelectedProviderEndpoint, UnfencedProviderRequest, ROOT_UID,
};
use crate::evaluator_protocol::EvaluationRequest;
use crate::provider_admission::test_support::ProviderRevocation;
use crate::root_selector::selected_image_and_launch;
use crate::sandbox_provider_protocol::{
    AdmittedSandboxProvider, AuthenticatedCancellation, AuthenticatedReconciliation,
    PayloadDescriptor, ReconciliationEvidenceFields, SandboxAdmissionError, SandboxCancelRequest,
    SandboxProviderError, SandboxProviderErrorCode, SandboxProviderReceipt, SandboxProviderResult,
    SandboxReconcileRequest, SandboxTrustError, SelectorGrantCommitment,
};
use crate::selector::installation::authority::{
    AdmittedSelectorProvider, AuthenticatedSelectorBootstrap, ProviderAdmissionFailure,
};
use crate::selector::SelectorBoundaryError;

/// How long a guest execute waits, after one `SandboxUnavailable` refusal (SPE1 `11`), before it
/// asks again.
const OPEN_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// The selector provider transport of one guest test run.
#[derive(Debug)]
pub struct GuestProviderClient(ProviderTransport);

impl GuestProviderClient {
    /// A client for the root-owned execute socket of the provider process
    /// `main_pid`; its start time is read here.
    ///
    /// # Errors
    /// Fails closed when the socket is absent, replaced, insecure or outside
    /// a root-owned directory chain, or when the process is not running.
    pub fn for_provider_process(
        execute_socket: &Path,
        main_pid: NonZeroU64,
    ) -> Result<Self, SelectorBoundaryError> {
        Self::bound_to_process(
            execute_socket,
            ROOT_UID,
            require_root_owned_endpoint,
            main_pid,
        )
    }

    /// [`Self::for_provider_process`] for the execute socket that SIC1 names.
    ///
    /// # Errors
    /// As [`Self::for_provider_process`].
    pub fn for_admitted_provider(
        admitted: &AdmittedSelectorProvider,
        main_pid: NonZeroU64,
    ) -> Result<Self, SelectorBoundaryError> {
        Self::for_provider_process(admitted.selected_provider_sockets().0, main_pid)
    }

    /// Bind both SIC1 endpoints to the admitted provider process.
    ///
    /// # Errors
    /// Fails closed when either endpoint or the process identity cannot be verified.
    pub fn for_admitted_provider_with_control(
        admitted: &AdmittedSelectorProvider,
        main_pid: NonZeroU64,
    ) -> Result<Self, SelectorBoundaryError> {
        Self::bound_to_endpoints(
            admitted.selected_provider_sockets(),
            ROOT_UID,
            require_root_owned_endpoint,
            main_pid,
        )
    }

    fn bound_to_process<'a>(
        execute_socket: &'a Path,
        owner: u32,
        validate: impl Fn(&'a Path) -> Result<&'a Path, SelectorBoundaryError>,
        main_pid: NonZeroU64,
    ) -> Result<Self, SelectorBoundaryError> {
        Self::bound_to_endpoints((execute_socket, execute_socket), owner, validate, main_pid)
    }

    fn bound_to_endpoints<'a>(
        sockets: (&'a Path, &'a Path),
        owner: u32,
        validate: impl Fn(&'a Path) -> Result<&'a Path, SelectorBoundaryError>,
        main_pid: NonZeroU64,
    ) -> Result<Self, SelectorBoundaryError> {
        process_start_time_ticks(main_pid).and_then(|ticks| {
            SelectedProviderEndpoint::from_paths_with_validation(
                sockets.0, sockets.1, owner, validate,
            )
            .map(|(execute, control)| {
                Self(provider_transport(execute, control).expecting(main_pid.get(), ticks))
            })
        })
    }

    /// Run one SPX1 exchange with its staged input.
    ///
    /// # Errors
    /// [`GuestExecuteError`] says whether an AGR1 was authenticated.
    pub fn execute(
        &self,
        admitted: &AdmittedSandboxProvider,
        commitment: &SelectorGrantCommitment,
        evaluation: &EvaluationRequest,
        spx1: &[u8],
        input: &mut (impl Read + Seek),
        watchdog: Duration,
    ) -> Result<GuestTerminal, GuestExecuteError> {
        self.execute_staged(
            admitted,
            commitment,
            &GuestExecuteJob { evaluation, spx1 },
            input,
            watchdog,
            &mut UnfencedProviderRequest,
        )
    }

    fn execute_staged(
        &self,
        admitted: &AdmittedSandboxProvider,
        commitment: &SelectorGrantCommitment,
        job: &GuestExecuteJob<'_>,
        input: &mut (impl Read + Seek),
        watchdog: Duration,
        admission: &mut impl ProviderRequestAdmission,
    ) -> Result<GuestTerminal, GuestExecuteError> {
        self.0
            .execute_staged(
                admitted,
                commitment,
                job.evaluation,
                job.spx1,
                input,
                watchdog,
                admission,
            )
            .map(GuestTerminal::from)
            .map_err(GuestExecuteError::from)
    }

    /// The grant commitment and watchdog the selector derives for case `ordinal` of `evaluation`.
    ///
    /// This is exactly the selector's three steps (`root_selector`): resolve the installed case,
    /// select and admit the image and launch policy at `now_secs`, and derive the commitment from
    /// the admitted provider, the EVR1 request and the case's EAI1 attempt, with no network plan.
    ///
    /// # Errors
    /// [`GuestCommitmentError`] when the evaluation names no sandbox requirement, the case does
    /// not resolve, the image or launch policy is refused, or the commitment cannot be derived.
    pub fn commitment(
        admitted: &AdmittedSelectorProvider,
        evaluation: &EvaluationRequest,
        ordinal: u16,
        now_secs: u64,
    ) -> Result<GuestCommitment, GuestCommitmentError> {
        let requirement = evaluation
            .sandbox_requirement
            .as_ref()
            .ok_or(GuestCommitmentError)?;
        let resolved = admitted
            .bootstrap()
            .resolve_installed_case(evaluation, ordinal)
            .map_err(commitment_refused)?;
        let (image, launch) = selected_image_and_launch(admitted, requirement, now_secs)
            .map_err(commitment_refused)?;
        let commitment = admitted
            .provider()
            .derive_selector_grant_commitment(
                &image.image,
                &launch,
                evaluation,
                resolved.attempt(),
                &[],
            )
            .map_err(commitment_refused)?;
        Ok(GuestCommitment {
            commitment,
            watchdog: Duration::from_millis(resolved.attempt().watchdog_ms),
        })
    }

    /// Send one SRQ1 and authenticate its SRY1, recomputing the tuple when
    /// `accepted` is given.
    ///
    /// # Errors
    /// [`GuestControlError`] for an unreachable provider, a refusal, or an
    /// answer that fails authentication or contradicts `accepted`.
    pub fn reconcile(
        &self,
        admitted: &AdmittedSandboxProvider,
        request: &SandboxReconcileRequest,
        bytes: &[u8],
        accepted: Option<&ReconciliationEvidenceFields>,
        timeout: Duration,
    ) -> Result<AuthenticatedReconciliation, GuestControlError> {
        self.0
            .reconcile(admitted, request, bytes, accepted, timeout)
            .map_err(GuestControlError::from)
    }
}

/// An independently verifiable `SPX1`, `EAI1`, and grant commitment for one
/// installed case `ordinal` of `evaluation`.
#[derive(Debug)]
pub struct OrdinalGuestAttempt {
    /// Canonical `SPX1` bytes bound to the resolved `EAI1` input.
    pub spx1: Vec<u8>,
    /// Canonical `EAI1` input bytes for `pos-sandboxd`.
    pub input: Vec<u8>,
    /// The selector grant commitment and attempt watchdog.
    pub commitment: GuestCommitment,
}

/// Build an independently verifiable attempt for installed case `ordinal` of
/// `admitted` and `evaluation`, deriving a unique nonce, `SPX1`, `EAI1`, and
/// grant commitment.
///
/// # Errors
/// Returns [`GuestCommitmentError`] when encoding, case resolution, or
/// commitment derivation fails.
pub fn build_ordinal_guest_attempt(
    admitted: &AdmittedSelectorProvider,
    evaluation: &EvaluationRequest,
    ordinal: u16,
    now_secs: u64,
) -> Result<OrdinalGuestAttempt, GuestCommitmentError> {
    let [hi, lo] = ordinal.to_be_bytes();
    let nonce_digest = blake3::hash(&[0x4e, 0x49, hi, lo]);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_digest.as_bytes()[..16]);

    let mut input = Vec::new();
    let spx1 = admitted
        .bootstrap()
        .resolve_installed_case(evaluation, ordinal)
        .ok()
        .and_then(|resolved| {
            crate::adapter_transport::write_attempt(&mut input, resolved.attempt())
                .ok()
                .map(|()| resolved)
        })
        .and_then(|resolved| {
            crate::selector_protocol::execute_request_for_case(
                admitted,
                evaluation,
                &resolved,
                sandbox_input_descriptor(&input),
                ordinal,
                nonce,
            )
            .ok()
        })
        .and_then(|request| request.to_canonical_cbor().ok())
        .ok_or(GuestCommitmentError)?;
    let commitment = GuestProviderClient::commitment(admitted, evaluation, ordinal, now_secs)?;

    Ok(OrdinalGuestAttempt {
        spx1,
        input,
        commitment,
    })
}

/// The `SandboxInputBytes` descriptor of the exact `EAI1` input bytes.
fn sandbox_input_descriptor(input: &[u8]) -> PayloadDescriptor {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.SandboxInputBytes.v1\0");
    hasher.update(input);
    PayloadDescriptor {
        byte_length: input.len() as u64,
        digest: *hasher.finalize().as_bytes(),
    }
}

/// Verified stdout and kernel-audited evidence from a completed Air-Gapped
/// [`GuestExecution`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompletedAirGappedOutput {
    /// The output bytes of the confined adapter's verified `EAO1` observation.
    pub stdout: Vec<u8>,
    /// BLAKE3 digest of the signed `SPR1` receipt.
    pub receipt_digest: [u8; 32],
    /// Self-digest of the authenticated `AGR1` admission grant.
    pub agr1_digest: [u8; 32],
}

impl GuestExecution {
    /// Extract verified stdout and kernel-audited evidence from a completed
    /// Air-Gapped execution (requires `Completed` outcome, non-zero `KOE1`
    /// digest, empty network transcripts, and a verified output that is an
    /// `EAO1` observation of output bytes).
    ///
    /// # Errors
    /// Returns [`GuestReportError`] when any record fails to decode or any
    /// Air-Gapped kernel-audit invariant is not met.
    pub fn completed_air_gapped_output(
        &mut self,
    ) -> Result<CompletedAirGappedOutput, GuestReportError> {
        let result =
            SandboxProviderResult::from_canonical_cbor(self.spy1_bytes()).map_err(unreportable)?;
        let receipt =
            SandboxProviderReceipt::from_canonical_cbor(self.spr1_bytes()).map_err(unreportable)?;
        if !is_completed_air_gapped(
            result.outcome,
            receipt.kernel_observation_evidence,
            receipt.network_transcript_digests.is_empty(),
        ) {
            return Err(GuestReportError);
        }
        let stdout = self
            .with_verified_output(|_, reader| {
                crate::adapter_transport::read_observation(
                    reader,
                    crate::adapter_transport::MAX_OUTPUT_BYTES,
                )
                .map_err(super::io_error)
            })
            .map_err(unreportable)?
            .and_then(|observation| match observation.result {
                crate::evaluator::SubjectResult::Output(bytes) => Some(bytes),
                _ => None,
            })
            .ok_or(GuestReportError)?;
        Ok(CompletedAirGappedOutput {
            stdout,
            receipt_digest: *blake3::hash(self.spr1_bytes()).as_bytes(),
            agr1_digest: self.agr1_digest(),
        })
    }
}

fn is_completed_air_gapped(
    outcome: crate::sandbox_provider_protocol::SandboxTerminalOutcome,
    kernel_observation_evidence: [u8; 32],
    network_transcripts_empty: bool,
) -> bool {
    outcome == crate::sandbox_provider_protocol::SandboxTerminalOutcome::Completed
        && kernel_observation_evidence != [0; 32]
        && network_transcripts_empty
}

/// The selector-side calls of one guest exchange, which a test can stand in for.
///
/// [`GuestProviderClient`] is the only implementation outside tests.
pub trait GuestExchange {
    /// Run one SPX1 exchange. A `SandboxUnavailable` (SPE1 `11`) refusal
    /// checked before `window` expires on `clock` can trigger a retry after
    /// a pause. That retry can begin after the window ends.
    ///
    /// # Errors
    /// [`GuestWaitError`]: a transport failure, or the last refusal once the window is over or
    /// for any other refusal.
    fn execute_when_open(
        &self,
        admitted: &AdmittedSandboxProvider,
        grant: &GuestCommitment,
        job: &GuestExecuteJob<'_>,
        input: &mut (impl Read + Seek),
        clock: &impl GuestClock,
        window: Duration,
    ) -> Result<GuestExecution, GuestWaitError> {
        self.execute_observing_grant(admitted, grant, job, input, (clock, window), |_| {})
    }

    /// Execute as in [`Self::execute_when_open`] and notify `granted` after
    /// authenticating AGR1, before sending EAI1. The notification must return
    /// promptly so the exchange can proceed while an observer waits for release.
    ///
    /// # Errors
    /// As [`Self::execute_when_open`].
    fn execute_observing_grant(
        &self,
        admitted: &AdmittedSandboxProvider,
        grant: &GuestCommitment,
        job: &GuestExecuteJob<'_>,
        input: &mut (impl Read + Seek),
        wait: (&impl GuestClock, Duration),
        granted: impl FnMut([u8; 32]),
    ) -> Result<GuestExecution, GuestWaitError>;

    /// [`Self::execute_when_open`] reported as text: the lines of [`GuestExecution::report`], or
    /// the one `execute` line of an exchange that produced no execution.
    ///
    /// An execution whose records cannot be reported is the one line `execute unreportable`, which
    /// the guest checker refuses.
    fn execute_report(
        &self,
        admitted: &AdmittedSandboxProvider,
        grant: &GuestCommitment,
        job: &GuestExecuteJob<'_>,
        input: &mut (impl Read + Seek),
        clock: &impl GuestClock,
        window: Duration,
    ) -> Vec<String> {
        match self.execute_when_open(admitted, grant, job, input, clock, window) {
            Ok(execution) => executed_lines(execution),
            Err(error) => vec![failure_line(error)],
        }
    }

    /// Send one SCQ1 and authenticate its SCY1. `observers` are `(sent, recorded)`: `sent` is
    /// called once the SCQ1 is written and its write side closed, before the SCY1 is read, and
    /// not when the SCQ1 is not written; `recorded` is called once when the provider's SCA1 has
    /// been authenticated, and not when the provider sent none.
    ///
    /// # Errors
    /// [`GuestControlError`] for an unreachable provider, a refusal, or an
    /// answer that fails authentication.
    fn cancel(
        &self,
        admitted: &AdmittedSandboxProvider,
        request: &SandboxCancelRequest,
        bytes: &[u8],
        accepted_spy1_digest: Option<[u8; 32]>,
        timeout: Duration,
        observers: (impl FnOnce(), impl FnOnce()),
    ) -> Result<AuthenticatedCancellation, GuestControlError>;

    /// Send one RCC1 and RCU1 on the control socket and authenticate the RCA1 that answers
    /// them, as the selector does for a committed live update. The result is the attempt set
    /// that the acknowledgement reports cancelled.
    ///
    /// # Errors
    /// [`GuestRevocationError`] for an unreachable provider, or an answer that fails
    /// authentication or does not bind `revocation`.
    fn revoke(
        &self,
        admitted: &AdmittedSandboxProvider,
        revocation: &ProviderRevocation,
        timeout: Duration,
    ) -> Result<GuestAcknowledgement, GuestRevocationError>;

    /// Send one SDQ1 and return the exact SDY1 bytes of the runtime-signed answer, which
    /// proves that the provider has activated the admitted policy.
    ///
    /// # Errors
    /// Fails closed when the provider is unreachable or its answer fails authentication.
    fn describe(
        &self,
        admitted: &AdmittedSandboxProvider,
        request_id: [u8; 16],
        nonce: [u8; 16],
        timeout: Duration,
    ) -> Result<Vec<u8>, SelectorBoundaryError>;
}

impl GuestExchange for GuestProviderClient {
    fn execute_observing_grant(
        &self,
        admitted: &AdmittedSandboxProvider,
        grant: &GuestCommitment,
        job: &GuestExecuteJob<'_>,
        input: &mut (impl Read + Seek),
        wait: (&impl GuestClock, Duration),
        granted: impl FnMut([u8; 32]),
    ) -> Result<GuestExecution, GuestWaitError> {
        let mut observer = GrantObserver(granted);
        until_open(
            || {
                self.execute_staged(
                    admitted,
                    &grant.commitment,
                    job,
                    &mut *input,
                    grant.watchdog,
                    &mut observer,
                )
                .map(classify)
            },
            wait.0,
            wait.1,
        )
    }

    fn cancel(
        &self,
        admitted: &AdmittedSandboxProvider,
        request: &SandboxCancelRequest,
        bytes: &[u8],
        accepted_spy1_digest: Option<[u8; 32]>,
        timeout: Duration,
        observers: (impl FnOnce(), impl FnOnce()),
    ) -> Result<AuthenticatedCancellation, GuestControlError> {
        self.0
            .cancel_observing(
                admitted,
                request,
                (bytes, accepted_spy1_digest),
                timeout,
                observers,
            )
            .map_err(GuestControlError::from)
    }

    fn revoke(
        &self,
        admitted: &AdmittedSandboxProvider,
        revocation: &ProviderRevocation,
        timeout: Duration,
    ) -> Result<GuestAcknowledgement, GuestRevocationError> {
        self.0
            .exchange_revocation(
                revocation.context_bytes(),
                revocation.update_bytes(),
                timeout,
            )
            .map_err(GuestRevocationError::Unreachable)
            .and_then(|answer| {
                revocation
                    .acknowledged_attempts(admitted, &answer)
                    .map(|attempts| GuestAcknowledgement {
                        attempts,
                        digest: *blake3::hash(&answer).as_bytes(),
                    })
                    .map_err(|_| GuestRevocationError::Rejected)
            })
    }

    fn describe(
        &self,
        admitted: &AdmittedSandboxProvider,
        request_id: [u8; 16],
        nonce: [u8; 16],
        timeout: Duration,
    ) -> Result<Vec<u8>, SelectorBoundaryError> {
        self.0
            .authenticated_describe(admitted, request_id, nonce, timeout)
    }
}

struct GrantObserver<F>(F);

impl<F: FnMut([u8; 32])> ProviderRequestAdmission for GrantObserver<F> {
    fn begin(&mut self) -> Result<(), ProviderTransportError> {
        Ok(())
    }

    fn entered(&mut self) {}

    fn granted(&mut self, digest: [u8; 32]) {
        self.0(digest);
    }
}

/// The EVR1 request and the SPX1 bytes of one execute.
#[derive(Clone, Copy, Debug)]
pub struct GuestExecuteJob<'a> {
    /// The authenticated EVR1 request.
    pub evaluation: &'a EvaluationRequest,
    /// The exact SPX1 bytes.
    pub spx1: &'a [u8],
}

/// What the selector derives for one case before an execute.
#[derive(Debug)]
pub struct GuestCommitment {
    /// The grant commitment of the SPX1 request.
    pub commitment: SelectorGrantCommitment,
    /// The attempt's watchdog.
    pub watchdog: Duration,
}

/// The selector could not derive a grant commitment for the case.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the selector could not derive the grant commitment of the case")]
pub struct GuestCommitmentError;

fn commitment_refused<E>(_: E) -> GuestCommitmentError {
    GuestCommitmentError
}

/// The monotonic time and pause that `execute_when_open` waits with.
pub trait GuestClock {
    /// The time elapsed since the wait began.
    fn elapsed(&self) -> Duration;
    /// Wait `interval` before asking again.
    fn pause(&self, interval: Duration);
}

/// The system's monotonic clock, from the moment it is created.
#[derive(Debug)]
pub struct GuestInstantClock(Instant);

impl GuestInstantClock {
    /// A clock that starts now.
    #[must_use]
    pub fn start() -> Self {
        Self(Instant::now())
    }
}

impl GuestClock for GuestInstantClock {
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }

    fn pause(&self, interval: Duration) {
        std::thread::sleep(interval);
    }
}

/// How one exchange ended, as the wait sees it.
#[derive(Debug, Eq, PartialEq)]
enum Exchange<T> {
    /// The provider executed and answered.
    Done(T),
    /// The provider refused with an authenticated SPE1 of this code, if it decodes.
    Refused(Option<SandboxProviderErrorCode>),
}

fn classify(terminal: GuestTerminal) -> Exchange<GuestExecution> {
    match terminal {
        GuestTerminal::Execution(execution) => Exchange::Done(execution),
        error @ GuestTerminal::Error(_) => Exchange::Refused(error.refusal_code()),
    }
}

/// Ask again after an SPE1 `11` answer while `clock` is inside `window` when it arrives.
///
/// The retry decision uses the time when the refusal is checked. A retry
/// after the pause can start after the window. The case's own deadline
/// bounds each exchange.
///
/// The number of pauses is bounded by the window too, whatever the clock says: one pause per
/// [`OPEN_RETRY_INTERVAL`] of it, rounded up, then one last exchange. A clock that never advances
/// therefore ends the wait instead of keeping it asking.
fn until_open<T>(
    mut exchange: impl FnMut() -> Result<Exchange<T>, GuestExecuteError>,
    clock: &impl GuestClock,
    window: Duration,
) -> Result<T, GuestWaitError> {
    let pauses = window.as_nanos().div_ceil(OPEN_RETRY_INTERVAL.as_nanos());
    for _ in 0..pauses {
        match exchange().map_err(GuestWaitError::Execute)? {
            Exchange::Done(value) => return Ok(value),
            Exchange::Refused(Some(SandboxProviderErrorCode::SandboxUnavailable))
                if clock.elapsed() < window =>
            {
                clock.pause(OPEN_RETRY_INTERVAL);
            }
            Exchange::Refused(code) => return Err(GuestWaitError::Refused(code)),
        }
    }
    match exchange().map_err(GuestWaitError::Execute)? {
        Exchange::Done(value) => Ok(value),
        Exchange::Refused(code) => Err(GuestWaitError::Refused(code)),
    }
}

/// Why `execute_when_open` produced no execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GuestWaitError {
    /// The exchange failed.
    #[error("provider execute failed: {0}")]
    Execute(GuestExecuteError),
    /// The final provider refusal, with this closed code if its SPE1 decodes. It may differ from
    /// an earlier `SandboxUnavailable` (`11`) answer when the retry window ends.
    #[error("provider refused the execute: {0:?}")]
    Refused(Option<SandboxProviderErrorCode>),
}

/// One authenticated reply of the provider.
#[derive(Debug)]
pub enum GuestTerminal {
    /// AGR1, SPR1, SPY1 and the SAU1 chain.
    Execution(GuestExecution),
    /// The exact authenticated SPE1 bytes of a pre-admission refusal.
    Error(Vec<u8>),
}

impl GuestTerminal {
    /// The closed failure code of an authenticated SPE1 refusal, if it decodes.
    #[must_use]
    pub fn refusal_code(&self) -> Option<SandboxProviderErrorCode> {
        match self {
            Self::Error(bytes) => SandboxProviderError::from_canonical_cbor(bytes)
                .ok()
                .map(|error| error.code),
            Self::Execution(_) => None,
        }
    }
}

impl From<AuthenticatedProviderTerminal> for GuestTerminal {
    fn from(terminal: AuthenticatedProviderTerminal) -> Self {
        match terminal {
            AuthenticatedProviderTerminal::Execution(execution) => {
                Self::Execution(GuestExecution(execution))
            }
            AuthenticatedProviderTerminal::Error(error) => Self::Error(error),
        }
    }
}

/// Complete provider evidence, authenticated against the admitted provider.
#[derive(Debug)]
pub struct GuestExecution(AuthenticatedProviderExecution);

#[cfg(feature = "test-support")]
impl GuestExecution {
    /// An execution of the given frames that no provider produced, for tests
    /// of the code that reads one. Its digests are fixed filler.
    #[must_use]
    pub fn from_frames_for_test(
        grant: Vec<u8>,
        receipt: Vec<u8>,
        result: Vec<u8>,
        audit: Vec<Vec<u8>>,
    ) -> Self {
        Self(AuthenticatedProviderExecution::from_test_frames(
            grant, receipt, result, audit, None,
        ))
    }
}

impl GuestExecution {
    /// The AGR1 self-digest.
    #[must_use]
    pub const fn agr1_digest(&self) -> [u8; 32] {
        self.0.agr1_digest()
    }

    /// The digests the selector recomputes the reconciliation tuple from.
    #[must_use]
    pub const fn accepted_evidence(&self, attempt_id: [u8; 16]) -> ReconciliationEvidenceFields {
        self.0.accepted_evidence(attempt_id)
    }

    /// The exact AGR1 bytes.
    #[must_use]
    pub fn agr1_bytes(&self) -> &[u8] {
        self.0.agr1_bytes()
    }

    /// The exact SPR1 bytes.
    #[must_use]
    pub fn spr1_bytes(&self) -> &[u8] {
        self.0.spr1_bytes()
    }

    /// The exact terminal SPY1 bytes.
    #[must_use]
    pub fn spy1_bytes(&self) -> &[u8] {
        self.0.spy1_bytes()
    }

    /// The exact SAU1 bytes in received order.
    #[must_use]
    pub fn sau1_frames(&self) -> &[Vec<u8>] {
        self.0.sau1_frames()
    }

    /// The guest evidence of this execution: `execute executed`, then one `NAME<TAB>VALUE` line
    /// each.
    ///
    /// These are the selector's own observations: the SPY1 outcome and SAU1 event codes, whether
    /// SPR1 names a `ReadyV1` and a `ReleaseV1`, the RQE1, KOE1 and TME2 digests SPR1 carries, the
    /// BLAKE3 digests of the signed raw bytes and, when the execution staged an output, the length
    /// and digest of the verified output bytes.
    /// The RQE1, KOE1 and TME2 records themselves are not delivered to the selector.
    ///
    /// # Errors
    /// [`GuestReportError`] when a signed record does not decode or the output cannot be read.
    pub fn report(&mut self) -> Result<Vec<String>, GuestReportError> {
        self.report_rows(false)
    }

    /// The report of a qualification run: [`Self::report`] with the attempt identity row and
    /// the termination digest under the name `termination`.
    ///
    /// # Errors
    /// [`GuestReportError`] when a signed record does not decode or the output cannot be read.
    pub fn qualified_report(&mut self) -> Result<Vec<String>, GuestReportError> {
        self.report_rows(true)
    }

    fn report_rows(&mut self, qualified: bool) -> Result<Vec<String>, GuestReportError> {
        let result =
            SandboxProviderResult::from_canonical_cbor(self.spy1_bytes()).map_err(unreportable)?;
        let receipt =
            SandboxProviderReceipt::from_canonical_cbor(self.spr1_bytes()).map_err(unreportable)?;
        let mut lines = vec!["execute\texecuted".to_owned()];
        lines.extend(outcome_lines(&result, &receipt, qualified));
        lines.extend(raw_lines(self));
        lines.extend(self.output_line()?);
        Ok(lines)
    }

    /// The output's line, when the result names an output.
    fn output_line(&mut self) -> Result<Option<String>, GuestReportError> {
        self.with_verified_output(|_, reader| {
            let mut hasher = blake3::Hasher::new();
            let length = std::io::copy(reader, &mut hasher).map_err(super::io_error)?;
            Ok(format!(
                "output\t{length}\t{}",
                lower_hex(hasher.finalize().as_bytes())
            ))
        })
        .map_err(unreportable)
    }

    /// The verified output descriptor with a stream of its exact bytes.
    ///
    /// # Errors
    /// A closed I/O failure, or the failure `compose` returns.
    pub fn with_verified_output<T>(
        &mut self,
        compose: impl FnOnce(&PayloadDescriptor, &mut dyn Read) -> Result<T, SelectorBoundaryError>,
    ) -> Result<Option<T>, SelectorBoundaryError> {
        self.0.with_verified_output(compose)
    }
}

/// The report of an execution, or the one line `execute unreportable`.
fn executed_lines(mut execution: GuestExecution) -> Vec<String> {
    execution
        .report()
        .unwrap_or_else(|_| vec!["execute\tunreportable".to_owned()])
}

/// The report line of an exchange that produced no execution.
fn failure_line(error: GuestWaitError) -> String {
    match error {
        GuestWaitError::Refused(Some(code)) => format!("execute\trefused\t{code:?}"),
        GuestWaitError::Refused(None) => "execute\trefused\tundecodable".to_owned(),
        GuestWaitError::Execute(error) => format!("execute\tfailed\t{error}"),
    }
}

/// The execution's records could not be reported.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the execution's signed records could not be reported")]
pub struct GuestReportError;

fn unreportable<E>(_: E) -> GuestReportError {
    GuestReportError
}

fn presence(digest: Option<&[u8; 32]>) -> &'static str {
    digest.map_or("absent", |_| "present")
}

const fn termination_label(qualified: bool) -> &'static str {
    if qualified {
        "termination"
    } else {
        "tme2"
    }
}

fn outcome_lines(
    result: &SandboxProviderResult,
    receipt: &SandboxProviderReceipt,
    qualified: bool,
) -> Vec<String> {
    let attempt = qualified.then(|| format!("attempt\t{}", lower_hex(&result.attempt_id)));
    let termination = termination_label(qualified);
    let mut lines = vec![format!("outcome\t{:?}", result.outcome)];
    lines.extend(attempt);
    lines.extend([
        format!(
            "events\t{}",
            result
                .operational_events
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(",")
        ),
        format!("ready1\t{}", presence(receipt.ready1_digest.as_ref())),
        format!("release1\t{}", presence(receipt.release1_digest.as_ref())),
        format!(
            "rqe1\t{}",
            lower_hex(&receipt.requested_configuration_evidence)
        ),
        format!("koe1\t{}", lower_hex(&receipt.kernel_observation_evidence)),
        format!(
            "{termination}\t{}",
            lower_hex(&receipt.termination_evidence)
        ),
    ]);
    lines
}

fn raw_lines(execution: &GuestExecution) -> Vec<String> {
    let digest = |bytes: &[u8]| lower_hex(blake3::hash(bytes).as_bytes());
    let mut lines = vec![
        format!("agr1\t{}", lower_hex(&execution.agr1_digest())),
        format!("raw\tagr1\t{}", digest(execution.agr1_bytes())),
        format!("raw\tspr1\t{}", digest(execution.spr1_bytes())),
        format!("raw\tspy1\t{}", digest(execution.spy1_bytes())),
    ];
    lines.extend(
        execution
            .sau1_frames()
            .iter()
            .enumerate()
            .map(|(index, frame)| format!("raw\tsau1\t{index}\t{}", digest(frame))),
    );
    lines
}

fn lower_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").ok();
        hex
    })
}

/// Why an execute exchange produced no authenticated terminal.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GuestExecuteError {
    /// No AGR1 was authenticated.
    #[error("provider execution failed before admission")]
    BeforeAdmission,
    /// An authenticated AGR1 forbids fallback, and no terminal arrived.
    #[error("provider terminal unavailable after admission")]
    TerminalUnavailable {
        /// The authenticated AGR1 digest.
        agr1_digest: [u8; 32],
    },
    /// A frame or relationship after the AGR1 was invalid.
    #[error("provider evidence invalid after admission")]
    EvidenceInvalid {
        /// The authenticated AGR1 digest.
        agr1_digest: [u8; 32],
    },
}

impl From<ProviderTransportError> for GuestExecuteError {
    fn from(error: ProviderTransportError) -> Self {
        match error {
            ProviderTransportError::BeforeAdmission => Self::BeforeAdmission,
            ProviderTransportError::AfterAdmission {
                agr1_digest,
                failure: PostAdmissionProviderFailure::TerminalUnavailable,
            } => Self::TerminalUnavailable { agr1_digest },
            ProviderTransportError::AfterAdmission {
                agr1_digest,
                failure: PostAdmissionProviderFailure::EvidenceInvalid,
            } => Self::EvidenceInvalid { agr1_digest },
        }
    }
}

/// The class of an authenticated SPE1 answering SCQ1 or SRQ1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuestRefusal {
    /// SPE1 `11`: the response was still pending.
    Pending,
    /// SPE1 `12`: the control pool or the request ledger is full.
    Busy,
    /// SPE1 `14`: the attempt cannot be proved clean now.
    CleanupFailed,
    /// SPE1 `15`: the attempt and grant pair is unknown.
    UnknownAttempt,
    /// SPE1 `16`: the request ID was reused with other bytes.
    RequestIdReuse,
    /// Any other authenticated code.
    Other,
}

impl From<ProviderControlRefusal> for GuestRefusal {
    fn from(refusal: ProviderControlRefusal) -> Self {
        match refusal {
            ProviderControlRefusal::Pending11 => Self::Pending,
            ProviderControlRefusal::Busy12 => Self::Busy,
            ProviderControlRefusal::CleanupFailed14 => Self::CleanupFailed,
            ProviderControlRefusal::UnknownAttempt15 => Self::UnknownAttempt,
            ProviderControlRefusal::RequestIdReuse16 => Self::RequestIdReuse,
            ProviderControlRefusal::Other => Self::Other,
        }
    }
}

/// Why one cancel or reconcile produced no authenticated success.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GuestControlError {
    /// The provider could not be reached or framed its answer incorrectly.
    #[error("provider control exchange failed: {0}")]
    Unreachable(SelectorBoundaryError),
    /// The provider answered with an authenticated SPE1.
    #[error("provider refused the control request: {0:?}")]
    Refused(GuestRefusal),
    /// The answer failed authentication or contradicted the selector.
    #[error("provider control answer was rejected: {0}")]
    Rejected(SandboxAdmissionError),
}

/// The authenticated acknowledgement of one revocation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestAcknowledgement {
    /// The attempts that the provider reports cancelled.
    pub attempts: Vec<[u8; 16]>,
    /// The BLAKE3 digest of the signed RCA1 frame as received, not the record's own self-digest.
    pub digest: [u8; 32],
}

/// Why one revocation produced no authenticated acknowledgement.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GuestRevocationError {
    /// The provider could not be reached or framed its answer incorrectly.
    #[error("provider revocation exchange failed: {0}")]
    Unreachable(SelectorBoundaryError),
    /// The answer failed authentication or does not bind the revocation.
    #[error("provider revocation answer was rejected")]
    Rejected,
}

/// Why the admission of an installed provider is no refusal that a conformance case witnesses.
#[derive(Debug, thiserror::Error)]
pub enum GuestAdmissionError {
    /// The provider was admitted.
    #[error("the provider was admitted")]
    Admitted,
    /// The admission failed for a reason that no SPE1 code names.
    #[error("the provider admission failed without a matching refusal code: {0}")]
    Unclassified(String),
}

/// The SPE1 code that matches why the selected provider's admission is refused.
///
/// A revoked signer or artifact is `TrustRevoked`, and a required host feature that is absent or
/// failed is `ProviderCapabilityMissing`.
///
/// # Errors
/// [`GuestAdmissionError`] when the provider is admitted or refused for another reason.
pub fn admission_refusal(
    bootstrap: AuthenticatedSelectorBootstrap,
) -> Result<SandboxProviderErrorCode, GuestAdmissionError> {
    match bootstrap.admit_provider_classified() {
        Ok(_) => Err(GuestAdmissionError::Admitted),
        Err(failure) => refusal_code(failure),
    }
}

fn refusal_code(
    failure: ProviderAdmissionFailure,
) -> Result<SandboxProviderErrorCode, GuestAdmissionError> {
    match failure {
        ProviderAdmissionFailure::Admission(
            SandboxAdmissionError::Revoked
            | SandboxAdmissionError::Trust(SandboxTrustError::Revoked),
        ) => Ok(SandboxProviderErrorCode::TrustRevoked),
        ProviderAdmissionFailure::Admission(SandboxAdmissionError::HostCapabilityMismatch) => {
            Ok(SandboxProviderErrorCode::ProviderCapabilityMissing)
        }
        other => Err(GuestAdmissionError::Unclassified(other.to_string())),
    }
}

impl From<ProviderControlError> for GuestControlError {
    fn from(error: ProviderControlError) -> Self {
        match error {
            ProviderControlError::Boundary(error) => Self::Unreachable(error),
            ProviderControlError::Refused(refusal) => Self::Refused(refusal.into()),
            ProviderControlError::Evidence(error) => Self::Rejected(error),
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
