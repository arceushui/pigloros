mod admission;
mod audit;
mod authority;
mod codec;
mod evidence;
mod execution;
mod launch;
mod network;
mod operations;
mod policy;
mod reconciliation;
mod revocation;
mod revocation_update;
mod signing;
mod termination;
mod trust;

pub(crate) const REQUIRED_HOST_FEATURES: [&str; 16] = [
    "broker-lifecycle",
    "cgroup-kill",
    "cgroup-v2-cpu",
    "cgroup-v2-memory",
    "cgroup-v2-pids",
    "ipc-namespace",
    "limit-observation",
    "managed-attempt-exec",
    "mount-namespace",
    "network-namespace",
    "nftables-atomic",
    "pid-namespace",
    "process-isolation-controls",
    "signed-root-image",
    "user-namespace",
    "uts-namespace",
];

#[cfg(target_os = "linux")]
pub use network::{
    serve_proxy, LocalNetworkSession, LocalNetworkTermination, LocalProxyBinding,
    NetworkCaptureStore, NetworkCaptureStoreError, NetworkEndpointConnector,
    ReplayedNetworkExchange,
};
pub use network::{
    NetworkExchangeFailure, NetworkExchangeReply, NetworkExchangeRequest,
    NetworkExchangeTranscript, NetworkRetentionPolicy,
};
pub use policy::{SandboxAdministratorPolicy, SandboxPolicySelection};
pub use revocation::{SandboxRevocationSnapshot, SandboxTrustError};
pub use revocation_update::{
    AuthenticatedRevocationAcknowledgement, RecoveryCancellationContext, RevocationAcknowledgement,
    RevocationAcknowledgementFields, RevocationUpdateRequest, SandboxRevocationUpdateError,
};

pub(crate) fn attempt_values(attempts: &[[u8; 16]]) -> ciborium::value::Value {
    ciborium::value::Value::Array(
        attempts
            .iter()
            .map(|attempt| ciborium::value::Value::Bytes(attempt.to_vec()))
            .collect(),
    )
}

pub(crate) fn validate_attempt_ids(
    attempts: &[[u8; 16]],
) -> Result<(), SandboxProviderProtocolError> {
    if attempts.len() > 256 {
        return Err(SandboxProviderProtocolError::FieldOutOfBounds);
    }
    if attempts.contains(&[0; 16]) || !attempts.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(SandboxProviderProtocolError::NonCanonicalOrder);
    }
    Ok(())
}
pub use trust::{SandboxTrustCertificate, SandboxTrustKey, SandboxTrustRole, SandboxTrustSnapshot};

pub use admission::{
    AdmittedSandboxImage, AdmittedSandboxProvider, AuthenticatedAdmissionGrant,
    AuthenticatedCancellation, AuthenticatedReconciliation, AuthenticatedSandboxProviderReceipt,
    AuthenticatedSandboxProviderResult, HostCapabilityProfile, HostFeatureProof,
    LocalNetworkAdmission, NetworkProxyLimits, ProviderConformanceReport, SandboxAdmissionError,
    SandboxImageProofError, SandboxProviderAdmissionInputs, SelectorGrantCommitment,
    TerminalEvidenceCheck, VerifiedSandboxImageProof,
};
pub use audit::{SandboxAuditRecord, SandboxAuditRecordFields};
pub use authority::{
    LaunchPolicy, NetworkCapability, PartitionDescriptor, PartitionRole, Pkcs7Proof,
    ProviderCapability, SandboxArchitecture, SandboxExecutionMode, SandboxLimit,
    SandboxProviderManifest, SandboxSyscallSet, SignedImageManifest,
};
pub use evidence::{
    AdmissionLedger, AttemptEvidence, AttemptEvidenceContext, AttemptResponse, BlockIdentity,
    CgroupEmptyBasis, CgroupSources, CleanupRecord, DbusProperty, DbusValue, DeviceNumber,
    EffectiveLimitRecord, KernelObservationEvidence, KernelObservationEvidenceFields,
    KernelObservationStatus, LocalNetworkReadback, LocalNetworkRecord, NamespaceIdentity,
    ObservedKernelState, OutputCaptureRecord, ReadbackFirewallBase, ReadbackFirewallChain,
    ReadbackFirewallHook, ReadbackFirewallPolicy, ReadbackFirewallRule, ReadbackPrefix,
    ReadbackRoute, ReadbackVethEnd, RequestedConfigurationEvidence,
    RequestedConfigurationEvidenceFields, RootMount, RuntimeTimeoutProof, TerminationEvidence,
    TerminationEvidenceFields, TransferRecord, TERMINAL_STOP_TIMEOUT_USEC,
};
pub use execution::{
    AdmissionAuthority, AdmissionGrant, AdmissionGrantFields, ExecuteAuthority,
    NetworkExchangePlan, PayloadDescriptor, PayloadDirection, PayloadStreamValidator,
    ReceiptAuthority, SandboxExecuteRequest, SandboxPayloadChunk, SandboxProviderError,
    SandboxProviderErrorCode, SandboxProviderErrorFields, SandboxProviderReceipt,
    SandboxProviderReceiptFields, SandboxProviderResult, SandboxProviderResultFields,
    SandboxTerminalOutcome,
};
pub use launch::{
    blake3_digest_of, fdl1_digest, ExecutionRelease, ExecutionReleaseFields, FdIdentity,
    FdLayoutEntry, FdRole, LaunchParameters, LauncherReady, LauncherReadyFields,
};
pub use operations::{
    RequestAuthority, SandboxCancelRecorded, SandboxCancelRecordedFields, SandboxCancelRequest,
    SandboxCancelResponse, SandboxCancelResponseFields, SandboxCancellationResult,
    SandboxDescribeRequest, SandboxDescribeResponse, SandboxDescribeResponseFields,
    SandboxLocalError, SandboxLocalErrorCode, SandboxLocalErrorPhase, SandboxProviderOperation,
    SandboxReconcileRequest, SandboxReconcileResponse, SandboxReconcileResponseFields,
};
pub use reconciliation::{
    ReconciliationEvidence, ReconciliationEvidenceFields, RECONCILIATION_EVIDENCE_V1_BYTES,
    RECONCILIATION_EVIDENCE_V1_DOMAIN,
};
pub use signing::{
    Agr1, Rca1, Rls1, RuntimeSigned, Sau1, Sca1, Scy1, Sdy1, SelfDigested, Spe1, Spr1, Spy1, Sry1,
    Verified,
};
pub use termination::{
    attempt_watchdog_deadline, AttemptProgressCode, BarrierFailure, CancelSource, CgroupCounters,
    CgroupIdentity, CgroupSnapshot, CleanupResult, Contradiction, EndingCode,
    KernelObservationFacts, LaunchFailure, LocalNetworkTerminationCode, MainExitCode,
    OutputCaptureFacts, RequestedConfigurationStatus, ServiceFacts, ServiceResultCode,
    StartJobResult, TerminalCandidates, TerminalClassification, TerminalCode, TerminationFacts,
    UnitIdentity, WorkMountFacts, WorkStatfsFacts, MAX_WATCHDOG_MS, STOP_TIMEOUT_NS,
    WATCHDOG_GRACE_NS,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SandboxProviderProtocolError {
    #[error("invalid canonical sandbox-provider encoding")]
    InvalidEncoding,
    #[error("unsupported sandbox-provider record version")]
    UnsupportedVersion,
    #[error("sandbox-provider field is out of bounds")]
    FieldOutOfBounds,
    #[error("sandbox-provider collection is not canonically ordered")]
    NonCanonicalOrder,
    #[error("sandbox-provider fields are inconsistent")]
    InconsistentFields,
    #[error("sandbox-provider self-digest does not match")]
    DigestMismatch,
    #[error("sandbox-provider signature is invalid")]
    SignatureInvalid,
}
