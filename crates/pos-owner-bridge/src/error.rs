use pos_owner_bridge_codec::VerificationReason;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnavailableCode {
    PlatformUnsupported,
    RuntimeIntegrity,
    OverridePresent,
    CpuFeatures,
    PortUnavailable,
    LoopbackChanged,
    AssetIntegrity,
    InterfaceUnavailable,
    RngUnavailable,
    GenerationExhausted,
    PrfUnsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RejectedCode {
    Origin,
    RpIdHash,
    ClientDataType,
    Challenge,
    CrossOrigin,
    UserPresence,
    UserVerification,
    AttestationFormat,
    Algorithm,
    CoseKey,
    Extensions,
    Signature,
    CredentialMismatch,
    UserHandleMismatch,
    CounterRegression,
    BackupFlags,
    EnrollmentConfirmation,
    CredentialAlreadyBound,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolCode {
    CeremonyIdMismatch,
    HeaderTampered,
    GenerationMismatch,
    KindMismatch,
    UnexpectedState,
    CopyMismatch,
    LengthOutOfBounds,
    NonCanonical,
    Malformed,
    DuplicateDocumentLoad,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleCode {
    NavigationViolation,
    FrameCreated,
    RendererFailed,
    ControllerLost,
    ReadinessTimeout,
    InteractionTimeout,
    ChallengeExpired,
    ClientFailed,
    ForegroundUnavailable,
    EnrollmentBudgetExceeded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuarantineCode {
    CleanupTimeout,
    ControllerCloseFailed,
    StaleProcessPresent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerErrorKind {
    Wrap,
    Registry,
    DurableWrite,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerError {
    kind: OwnerErrorKind,
}

impl OwnerError {
    #[must_use]
    pub const fn new(kind: OwnerErrorKind) -> Self {
        Self { kind }
    }

    #[must_use]
    pub const fn kind(self) -> OwnerErrorKind {
        self.kind
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorClass {
    Unavailable,
    Rejected,
    Protocol,
    Lifecycle,
    Quarantine,
    Owner,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum BridgeError {
    #[error("owner bridge unavailable: {0:?}")]
    Unavailable(UnavailableCode),
    #[error("owner bridge rejected the ceremony: {0:?}")]
    Rejected(RejectedCode),
    #[error("owner bridge protocol violation: {0:?}")]
    Protocol(ProtocolCode),
    #[error("owner bridge lifecycle failure: {0:?}")]
    Lifecycle(LifecycleCode),
    #[error("owner bridge quarantined: {0:?}")]
    Quarantine(QuarantineCode),
    #[error("owner port failed: {0:?}")]
    Owner(OwnerError),
}

impl BridgeError {
    #[must_use]
    pub const fn from_verification_reason(reason: VerificationReason) -> Self {
        let rejected = match reason {
            VerificationReason::CeremonyIdMismatch => {
                return Self::Protocol(ProtocolCode::CeremonyIdMismatch);
            }
            VerificationReason::Malformed => return Self::Protocol(ProtocolCode::Malformed),
            VerificationReason::PrfUnsupported
            | VerificationReason::PrfMalformed
            | VerificationReason::PrfAbsent => {
                return Self::Unavailable(UnavailableCode::PrfUnsupported);
            }
            VerificationReason::Origin => RejectedCode::Origin,
            VerificationReason::RpIdHash => RejectedCode::RpIdHash,
            VerificationReason::ClientDataType => RejectedCode::ClientDataType,
            VerificationReason::Challenge => RejectedCode::Challenge,
            VerificationReason::CrossOrigin => RejectedCode::CrossOrigin,
            VerificationReason::UserPresence => RejectedCode::UserPresence,
            VerificationReason::UserVerification => RejectedCode::UserVerification,
            VerificationReason::AttestationFormat => RejectedCode::AttestationFormat,
            VerificationReason::Algorithm => RejectedCode::Algorithm,
            VerificationReason::CoseKey => RejectedCode::CoseKey,
            VerificationReason::Extensions => RejectedCode::Extensions,
            VerificationReason::Signature => RejectedCode::Signature,
            VerificationReason::CredentialMismatch => RejectedCode::CredentialMismatch,
            VerificationReason::UserHandleMismatch => RejectedCode::UserHandleMismatch,
            VerificationReason::CounterRegression => RejectedCode::CounterRegression,
            VerificationReason::BackupFlags => RejectedCode::BackupFlags,
        };
        Self::Rejected(rejected)
    }

    #[must_use]
    pub const fn is_security_event(self) -> bool {
        matches!(
            self,
            Self::Rejected(RejectedCode::CounterRegression | RejectedCode::EnrollmentConfirmation)
        )
    }

    #[must_use]
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::Unavailable(_) => ErrorClass::Unavailable,
            Self::Rejected(_) => ErrorClass::Rejected,
            Self::Protocol(_) => ErrorClass::Protocol,
            Self::Lifecycle(_) => ErrorClass::Lifecycle,
            Self::Quarantine(_) => ErrorClass::Quarantine,
            Self::Owner(_) => ErrorClass::Owner,
        }
    }

    #[must_use]
    pub const fn is_user_retryable(self) -> bool {
        matches!(
            self.class(),
            ErrorClass::Rejected | ErrorClass::Protocol | ErrorClass::Lifecycle
        )
    }
}

#[cfg(test)]
mod tests;
