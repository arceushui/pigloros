mod counters;
mod observed;
mod requested;
mod terminated;

use std::net::SocketAddr;
use std::ops::RangeInclusive;

use ciborium::value::Value;

use super::codec::{
    bytes_value, decode_document, digest32, encode, record_digest, self_digested, uint, uint_value,
    verify_digest,
};
use super::termination::{
    AttemptProgressCode, BarrierFailure, CancelSource, CleanupResult, Contradiction, EndingCode,
    LaunchFailure, LocalNetworkTerminationCode, MainExitCode, RequestedConfigurationStatus,
    ServiceResultCode, StartJobResult, TerminalCode,
};
use super::{
    AdmissionGrant, ExecutionRelease, LauncherReady, SandboxArchitecture, SandboxExecutionMode,
    SandboxLimit, SandboxProviderProtocolError, SandboxProviderReceipt, SandboxProviderResult,
    SandboxSyscallSet,
};

pub use observed::{
    BlockIdentity, DeviceNumber, KernelObservationEvidence, KernelObservationEvidenceFields,
    KernelObservationStatus, LocalNetworkReadback, NamespaceIdentity, ObservedKernelState,
    ReadbackFirewallBase, ReadbackFirewallChain, ReadbackFirewallHook, ReadbackFirewallPolicy,
    ReadbackFirewallRule, ReadbackPrefix, ReadbackRoute, ReadbackVethEnd, RootMount,
};
pub use requested::{
    DbusProperty, DbusValue, RequestedConfigurationEvidence, RequestedConfigurationEvidenceFields,
    TERMINAL_STOP_TIMEOUT_USEC,
};
pub use terminated::{
    AdmissionLedger, CgroupEmptyBasis, CgroupSources, CleanupRecord, LocalNetworkRecord,
    OutputCaptureRecord, RuntimeTimeoutProof, TerminationEvidence, TerminationEvidenceFields,
    TransferRecord,
};

type Result<T> = std::result::Result<T, SandboxProviderProtocolError>;

const TERMINAL_HOLD_SERVICE_TYPE: &str = "exec";

const OUTPUT_BYTES_LIMIT: u8 = 8;
const WORK_BYTES_LIMIT: u8 = 9;
const LIVE_ATTEMPTS_LIMIT: u8 = 13;
const INCOMPLETE_INPUTS_LIMIT: u8 = 14;

const fn work_block_bytes(architecture: SandboxArchitecture) -> &'static [u64] {
    match architecture {
        SandboxArchitecture::X86_64 => &[4096],
        SandboxArchitecture::Aarch64 => &[4096, 16_384, 65_536],
    }
}

macro_rules! closed_codes {
    ($($name:ident: [$($variant:ident),+ $(,)?];)+) => {$(
        impl TryFrom<u8> for $name {
            type Error = SandboxProviderProtocolError;

            fn try_from(code: u8) -> Result<Self> {
                [$(Self::$variant),+]
                    .into_iter()
                    .find(|value| *value as u8 == code)
                    .ok_or(SandboxProviderProtocolError::FieldOutOfBounds)
            }
        }

        impl From<$name> for u8 {
            fn from(value: $name) -> Self {
                value as Self
            }
        }
    )+};
}

closed_codes! {
    AttemptProgressCode: [NotStarted, StartedNotReleased, Released];
    LaunchFailure: [
        RootNotActivated, PreStartRecheckFailed, UnitRefFailed, OutputReservationRefused,
        StdioChannelFailed, AdmissionClosed, NetworkSetupFailed, ReplayUnavailable,
    ];
    StartJobResult: [Done, Canceled, Timeout, Failed, Dependency, Skipped];
    Contradiction: [IdentityChanged, TimeReversed, CounterDecreased];
    ServiceResultCode: [
        Success, Resources, Protocol, Timeout, ExitCode, Signal, CoreDump, Watchdog,
        StartLimitHit, OomKill, ExecCondition,
    ];
    MainExitCode: [NotExited, Exited, Killed, Dumped];
    EndingCode: [
        CgroupEmpty, WatchdogKilled, WatchdogKillFailed, ProtocolFailureKilled,
        ProtocolFailureKillFailed, Cancelled, CancelledWatchdogKilled,
        CancelledWatchdogKillFailed,
    ];
    BarrierFailure: [
        ReadyUnavailable, ReadyFraming, ReadyPidMismatch, ReadyMalformed, ReadyMismatch,
        RecheckAuthority, RecheckObservationUnavailable, RecheckObservationChanged,
        RecheckIdentityUnreadable, RecheckExecutableUnreadable, RecheckExpired,
        RecheckUnitChanged, ReleaseSend,
    ];
    LocalNetworkTerminationCode: [
        RemoteUnavailable, DigestMismatch, ProtocolFailure, CaptureFailure, ChannelFailure,
    ];
    CancelSource: [CancelRequest, Revocation];
    CleanupResult: [Proved, NotProved, NothingCommitted];
    RequestedConfigurationStatus: [Verified, NotRequested, Mismatch, ReadbackUnavailable];
    TerminalCode: [
        Cancelled, CleanupFailed, OomKilled, MemoryLimit, TaskLimit, Watchdog,
        FileOrOutputLimit, ProcessCrash, IpcFailure, ProtocolFailure,
    ];
    CgroupEmptyBasis: [Events, Deleted];
    ReadbackFirewallHook: [Input, Forward, Output];
    ReadbackFirewallPolicy: [Accept, Drop];
}

fn code<T>(value: &Value) -> Result<T>
where
    T: TryFrom<u8, Error = SandboxProviderProtocolError>,
{
    uint(value).and_then(|code| {
        u8::try_from(code)
            .map_err(|_| SandboxProviderProtocolError::FieldOutOfBounds)
            .and_then(T::try_from)
    })
}

fn code_value<T: Into<u8>>(code: T) -> Value {
    uint_value(u64::from(code.into()))
}

fn optional<T>(value: &Value, decode: impl FnOnce(&Value) -> Result<T>) -> Result<Option<T>> {
    if value == &Value::Null {
        Ok(None)
    } else {
        decode(value).map(Some)
    }
}

fn optional_value<T>(value: Option<T>, encode: impl FnOnce(T) -> Value) -> Value {
    value.map_or(Value::Null, encode)
}

fn uint_in(value: &Value, range: RangeInclusive<u64>) -> Result<u64> {
    uint(value).and_then(|number| {
        if range.contains(&number) {
            Ok(number)
        } else {
            Err(SandboxProviderProtocolError::FieldOutOfBounds)
        }
    })
}

fn u32_in(value: &Value, range: RangeInclusive<u32>) -> Result<u32> {
    uint(value).and_then(|number| {
        u32::try_from(number)
            .ok()
            .filter(|number| range.contains(number))
            .ok_or(SandboxProviderProtocolError::FieldOutOfBounds)
    })
}

fn digest(value: &Value) -> Result<[u8; 32]> {
    digest32(value).and_then(|digest| {
        if digest == [0; 32] {
            Err(SandboxProviderProtocolError::FieldOutOfBounds)
        } else {
            Ok(digest)
        }
    })
}

fn digest_value(digest: &[u8; 32]) -> Value {
    bytes_value(digest)
}

fn seal(magic: &str, unsigned: Vec<Value>) -> Result<Vec<u8>> {
    let unsigned = Value::Array(unsigned);
    record_digest(magic, &unsigned)
        .and_then(|digest| encode(&Value::Array(vec![unsigned, bytes_value(&digest)])))
}

fn open<T, const N: usize>(
    bytes: &[u8],
    magic: &str,
    max_bytes: usize,
    decode: impl FnOnce(&[Value; N]) -> Result<T>,
) -> Result<(T, [u8; 32])> {
    if bytes.len() > max_bytes {
        return Err(SandboxProviderProtocolError::FieldOutOfBounds);
    }
    let document = decode_document(bytes)?;
    let (fields, digest) = self_digested::<N>(&document, magic)?;
    let decoded = decode(fields)?;
    verify_digest(magic, fields, digest)?;
    Ok((decoded, digest))
}

const fn consistent(holds: bool) -> Result<()> {
    if holds {
        Ok(())
    } else {
        Err(SandboxProviderProtocolError::InconsistentFields)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AttemptEvidenceContext<'a> {
    pub attempt_id: [u8; 16],
    pub agr1_digest: [u8; 32],
    pub elm1_digest: [u8; 32],
    pub limits: EffectiveLimitRecord<'a>,
    pub mode: SandboxExecutionMode,
    pub architecture: SandboxArchitecture,
    pub syscall_set: &'a SandboxSyscallSet,
    pub ready: Option<&'a LauncherReady>,
    pub provider_namespaces: &'a [NamespaceIdentity; 6],
    pub planned_endpoints: &'a [SocketAddr],
}

#[derive(Clone, Copy, Debug)]
pub struct EffectiveLimitRecord<'a> {
    pub limits: &'a [SandboxLimit],
    pub broker_caps_digest: [u8; 32],
    pub apt1_digest: [u8; 32],
    pub lps1_digest: [u8; 32],
    pub execution_profile_digest: [u8; 32],
    pub fixture_digest: [u8; 32],
    pub runtime_attestation_key_id: &'a str,
}

impl EffectiveLimitRecord<'_> {
    pub(crate) fn digest(self) -> Result<[u8; 32]> {
        super::admission::effective_limits_digest(
            self.limits,
            self.broker_caps_digest,
            self.apt1_digest,
            self.lps1_digest,
            self.execution_profile_digest,
            self.fixture_digest,
            self.runtime_attestation_key_id,
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttemptEvidence {
    requested: RequestedConfigurationEvidence,
    observed: KernelObservationEvidence,
    termination: TerminationEvidence,
}

#[cfg(any(test, feature = "test-support"))]
impl AttemptEvidence {
    #[must_use]
    pub const fn fixture(
        requested: RequestedConfigurationEvidence,
        observed: KernelObservationEvidence,
        termination: TerminationEvidence,
    ) -> Self {
        Self {
            requested,
            observed,
            termination,
        }
    }
}

impl AttemptEvidence {
    /// # Errors
    /// `InconsistentFields` when any rule fails.
    pub fn verify(
        requested: RequestedConfigurationEvidence,
        observed: KernelObservationEvidence,
        termination: TerminationEvidence,
        previous: Option<&Self>,
        context: &AttemptEvidenceContext<'_>,
    ) -> Result<Self> {
        let evidence = Self {
            requested,
            observed,
            termination,
        };
        evidence
            .verify_terminal_hold(context)
            .and_then(|()| evidence.verify_attempt(context, previous))
            .map(|()| evidence)
    }

    fn verify_terminal_hold(&self, context: &AttemptEvidenceContext<'_>) -> Result<()> {
        consistent(
            context.syscall_set.architecture == context.architecture
                && self.requested.matches_syscall_set(context.syscall_set),
        )?;
        consistent(
            self.termination.fields().progress != AttemptProgressCode::Released
                || self.requested.fields().status == RequestedConfigurationStatus::Verified,
        )?;
        consistent(
            self.termination.runtime_timeout().is_none()
                || self.requested.matches_terminal_hold_service(),
        )
    }

    fn verify_attempt(
        &self,
        context: &AttemptEvidenceContext<'_>,
        previous: Option<&Self>,
    ) -> Result<()> {
        let limits = Limits::of(&context.limits, context.elm1_digest)?;
        consistent(
            self.bound(context)
                && self.observation_bound(context, limits.work)
                && self.termination_shaped(context.mode, limits.work)
                && self.ledger_within(limits)
                && self.classified()
                && self.chained(previous),
        )
    }

    /// # Errors
    /// `InconsistentFields` when a binding fails.
    pub fn verify_receipt(&self, receipt: &SandboxProviderReceipt) -> Result<()> {
        let termination = self.termination.fields();
        consistent(
            receipt.attempt_id == termination.attempt_id
                && [receipt.authority.agr1_digest, receipt.elm1_digest]
                    == [termination.agr1_digest, termination.elm1_digest]
                && [
                    receipt.requested_configuration_evidence,
                    receipt.kernel_observation_evidence,
                    receipt.termination_evidence,
                ] == [
                    self.requested.digest(),
                    self.observed.digest(),
                    self.termination.digest(),
                ]
                && receipt.ready1_digest == self.observed.fields().status.ready1_digest()
                && receipt.release1_digest.is_some()
                    == (termination.progress == AttemptProgressCode::Released),
        )
    }

    /// # Errors
    /// The decoders' closed errors, `SignatureInvalid` for a signature that
    /// does not verify under `key`, and `InconsistentFields` when a binding
    /// fails.
    pub fn verify_response(
        &self,
        response: &AttemptResponse<'_>,
        negative_probe_evidence: [u8; 32],
        key: &ed25519_dalek::VerifyingKey,
    ) -> Result<()> {
        let grant = AdmissionGrant::from_canonical_cbor(response.grant)?;
        grant.verify_signature(key)?;
        let receipt = SandboxProviderReceipt::from_canonical_cbor(response.receipt)?;
        receipt.verify_signature(key)?;
        let result = SandboxProviderResult::from_canonical_cbor(response.result)?;
        result.verify_signature(key)?;
        self.verify_receipt(&receipt)?;
        result.validate_receipt_lifecycle(&receipt)?;
        super::audit::authenticate_audit_chain(response.audit, &receipt, &result, key)?;
        consistent(
            granted(&grant, &receipt, &result)
                && receipt.negative_probe_evidence == negative_probe_evidence
                && self.reported(&result),
        )?;
        self.released(response.release, &receipt, key)
    }

    fn reported(&self, result: &SandboxProviderResult) -> bool {
        let termination = self.termination.fields();
        let code = termination.terminal_code;
        let outcome = self
            .termination
            .facts(&self.requested, &self.observed)
            .classify()
            .outcome();
        result.outcome == outcome
            && code.is_none_or(|code| result.operational_events.last() == Some(&code.code()))
            && result.output.as_ref().is_none_or(|output| {
                termination
                    .output_capture
                    .is_some_and(|capture| capture.accepted_bytes == output.byte_length)
            })
    }

    fn released(
        &self,
        release: Option<&[u8]>,
        receipt: &SandboxProviderReceipt,
        key: &ed25519_dalek::VerifyingKey,
    ) -> Result<()> {
        match (release, receipt.release1_digest) {
            (None, None) => Ok(()),
            (Some(bytes), Some(digest)) => {
                let release = ExecutionRelease::from_canonical_cbor(bytes)?;
                release.verify_signature(key)?;
                let fields = release.fields();
                consistent(
                    release.digest() == digest
                        && fields.attempt_id == receipt.attempt_id
                        && Some(fields.ready1_digest) == receipt.ready1_digest
                        && [fields.trs1_digest, fields.rvs1_digest, fields.apt1_digest]
                            == [
                                receipt.authority.trs1_digest,
                                receipt.authority.rvs1_digest,
                                receipt.authority.apt1_digest,
                            ]
                        && [
                            fields.trust_epoch,
                            fields.revocation_epoch,
                            fields.policy_epoch,
                        ] == [
                            receipt.trust_epoch,
                            receipt.revocation_epoch,
                            receipt.policy_epoch,
                        ]
                        && fields.runtime_attestation_key_id == receipt.runtime_attestation_key_id
                        && fields.observed_readback_digest == self.observed.digest()
                        && matches!(
                            self.observed.fields().status,
                            KernelObservationStatus::Observed { .. }
                        ),
                )
            }
            _ => consistent(false),
        }
    }

    fn bound(&self, context: &AttemptEvidenceContext<'_>) -> bool {
        let (requested, observed, termination) = (
            self.requested.fields(),
            self.observed.fields(),
            self.termination.fields(),
        );
        [
            requested.attempt_id,
            observed.attempt_id,
            termination.attempt_id,
        ] == [context.attempt_id; 3]
            && [
                requested.agr1_digest,
                observed.agr1_digest,
                termination.agr1_digest,
                termination.elm1_digest,
                termination.koe1_digest,
                observed.requested_configuration_evidence,
            ] == [
                context.agr1_digest,
                context.agr1_digest,
                context.agr1_digest,
                context.elm1_digest,
                self.observed.digest(),
                self.requested.digest(),
            ]
            && (requested.status == RequestedConfigurationStatus::NotRequested)
                == (termination.progress == AttemptProgressCode::NotStarted)
    }

    fn observation_bound(&self, context: &AttemptEvidenceContext<'_>, work_limit: u64) -> bool {
        match (&self.observed.fields().status, context.ready) {
            (KernelObservationStatus::NotReached, None) => true,
            (KernelObservationStatus::ObservationFailed { ready1_digest }, Some(ready)) => {
                *ready1_digest == ready.digest
            }
            (
                KernelObservationStatus::Observed {
                    ready1_digest,
                    observation,
                },
                Some(ready),
            ) => {
                *ready1_digest == ready.digest
                    && observation.matches_ready(ready, context.provider_namespaces)
                    && observation_planned(observation, work_limit, context)
            }
            _ => false,
        }
    }

    fn termination_shaped(&self, mode: SandboxExecutionMode, work_limit: u64) -> bool {
        let termination = self.termination.fields();
        let released = termination.progress == AttemptProgressCode::Released;
        let local = mode == SandboxExecutionMode::Local;
        let network = termination.local_network.is_some();
        self.setup_shaped(mode, work_limit)
            && if released {
                local == network
            } else {
                local || !network
            }
    }

    fn setup_shaped(&self, mode: SandboxExecutionMode, work_limit: u64) -> bool {
        self.work_after_shaped(work_limit)
            && match self.termination.fields().launch_failure {
                Some(LaunchFailure::NetworkSetupFailed) => mode == SandboxExecutionMode::Local,
                Some(LaunchFailure::ReplayUnavailable) => mode == SandboxExecutionMode::Replay,
                _ => true,
            }
    }

    const fn work_after_shaped(&self, work_limit: u64) -> bool {
        let observed = matches!(
            self.observed.fields().status,
            KernelObservationStatus::Observed { .. }
        );
        self.termination.fields().work_after.is_none() || (work_limit != 0 && observed)
    }

    fn ledger_within(&self, limits: Limits) -> bool {
        let termination = self.termination.fields();
        termination.admission.active_attempts <= limits.live_attempts
            && termination.admission.incomplete_inputs <= limits.incomplete_inputs
            && termination.output_capture.is_none_or(|capture| {
                capture.accepted_bytes <= limits.output
                    && (!capture.ceiling_reached || capture.accepted_bytes == limits.output)
            })
    }

    fn classified(&self) -> bool {
        let classification = self
            .termination
            .facts(&self.requested, &self.observed)
            .classify();
        let termination = self.termination.fields();
        classification.contradiction() == termination.contradiction
            && classification.code() == termination.terminal_code
    }

    fn chained(&self, previous: Option<&Self>) -> bool {
        match (
            self.termination.fields().previous_termination_digest,
            previous,
        ) {
            (None, None) => true,
            (Some(digest), Some(previous)) => {
                digest == previous.termination.digest()
                    && self.termination.succeeds(&previous.termination)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AttemptResponse<'a> {
    pub grant: &'a [u8],
    pub audit: &'a [Vec<u8>],
    pub receipt: &'a [u8],
    pub result: &'a [u8],
    pub release: Option<&'a [u8]>,
}

fn granted(
    grant: &AdmissionGrant,
    receipt: &SandboxProviderReceipt,
    result: &SandboxProviderResult,
) -> bool {
    let (admitted, received) = (&grant.authority, &receipt.authority);
    let by_grant = (
        [grant.request_id, grant.attempt_id],
        [
            grant.grant_digest(),
            grant.elm1_digest,
            admitted.hcp1_digest,
            admitted.spm1_digest,
            admitted.lps1_digest,
            admitted.sim1_digest,
            admitted.apt1_digest,
            admitted.trs1_digest,
            admitted.rvs1_digest,
        ],
        [
            grant.trust_epoch,
            grant.revocation_epoch,
            grant.policy_epoch,
        ],
        grant.runtime_attestation_key_id.as_str(),
    );
    let by_records = (
        [result.request_id, receipt.attempt_id],
        [
            received.agr1_digest,
            receipt.elm1_digest,
            receipt.hcp1_digest,
            received.spm1_digest,
            received.lps1_digest,
            received.sim1_digest,
            received.apt1_digest,
            received.trs1_digest,
            received.rvs1_digest,
        ],
        [
            receipt.trust_epoch,
            receipt.revocation_epoch,
            receipt.policy_epoch,
        ],
        receipt.runtime_attestation_key_id.as_str(),
    );
    by_grant == by_records
}

#[derive(Clone, Copy)]
struct Limits {
    output: u64,
    work: u64,
    live_attempts: u64,
    incomplete_inputs: u64,
}

impl Limits {
    fn of(record: &EffectiveLimitRecord<'_>, elm1_digest: [u8; 32]) -> Result<Self> {
        consistent(record.digest()? == elm1_digest)?;
        let limit = |id| {
            record
                .limits
                .iter()
                .find(|limit| limit.limit_id == id)
                .map(|limit| limit.value)
                .ok_or(SandboxProviderProtocolError::InconsistentFields)
        };
        Ok(Self {
            output: limit(OUTPUT_BYTES_LIMIT)?,
            work: limit(WORK_BYTES_LIMIT)?,
            live_attempts: limit(LIVE_ATTEMPTS_LIMIT)?,
            incomplete_inputs: limit(INCOMPLETE_INPUTS_LIMIT)?,
        })
    }
}

fn observation_planned(
    observation: &ObservedKernelState,
    work_limit: u64,
    context: &AttemptEvidenceContext<'_>,
) -> bool {
    work_capacity_matches(
        observation.work,
        work_limit,
        work_block_bytes(context.architecture),
    ) && network_readback_planned(observation.network_readback.as_ref(), context)
}

fn network_readback_planned(
    readback: Option<&LocalNetworkReadback>,
    context: &AttemptEvidenceContext<'_>,
) -> bool {
    let local = context.mode == SandboxExecutionMode::Local;
    readback.map_or(!local, |readback| {
        local && readback.planned(context.planned_endpoints)
    })
}

fn work_capacity_matches(work: Option<super::WorkMountFacts>, limit: u64, blocks: &[u64]) -> bool {
    work.map_or(limit == 0, |work| {
        limit != 0
            && blocks.iter().any(|block| {
                limit.div_ceil(*block).checked_mul(*block) == Some(work.capacity_bytes)
            })
    })
}
