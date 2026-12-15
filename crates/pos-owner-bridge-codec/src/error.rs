use core::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerBridgeCodecError {
    BufferTooSmall,
    InvalidControlHeaderLength,
    InvalidControlMagic,
    InvalidControlVersion,
    InvalidControlValue,
    NonzeroReserved,
    InvalidControlBounds,
    InvalidHttpRequest,
    InvalidCbor,
    NonCanonicalCbor,
    BoundsExceeded,
    TrailingBytes,
    InvalidPayload,
    /// A reply field failed a closed verification rule while it was decoded.
    ///
    /// Only the shape of the user handle and of the PRF fields can fail this
    /// way, because the typed reply cannot carry a malformed value on to the
    /// verifier.
    Verification(VerificationReason),
}

impl OwnerBridgeCodecError {
    const fn message(self) -> &'static str {
        match self {
            Self::BufferTooSmall => "owner-bridge output buffer is too small",
            Self::InvalidControlHeaderLength => "owner-bridge control header has an invalid length",
            Self::InvalidControlMagic => "owner-bridge control header has an invalid magic",
            Self::InvalidControlVersion => "owner-bridge control header has an invalid version",
            Self::InvalidControlValue => "owner-bridge control header has an invalid value",
            Self::NonzeroReserved => "owner-bridge input has a nonzero reserved field",
            Self::InvalidControlBounds => "owner-bridge control header has invalid bounds",
            Self::InvalidHttpRequest => "owner-bridge loopback HTTP request is invalid",
            Self::InvalidCbor => "owner-bridge input is not valid deterministic CBOR",
            Self::NonCanonicalCbor => "owner-bridge CBOR is not canonical",
            Self::BoundsExceeded => "owner-bridge input exceeds a closed bound",
            Self::TrailingBytes => "owner-bridge input has trailing bytes",
            Self::InvalidPayload => "owner-bridge payload violates its closed schema",
            Self::Verification(reason) => reason.message(),
        }
    }
}

impl fmt::Display for OwnerBridgeCodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}

/// Closed rejection reason for a `WebAuthn` reply; no variant carries payload
/// bytes, identifiers, challenges, or PRF material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationReason {
    CeremonyIdMismatch,
    PrfUnsupported,
    Malformed,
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
    PrfMalformed,
    PrfAbsent,
}

impl VerificationReason {
    const fn message(self) -> &'static str {
        match self {
            Self::CeremonyIdMismatch => "reply ceremony ID does not match the open ceremony",
            Self::PrfUnsupported => "credential reports no PRF support",
            Self::Malformed => "reply is structurally malformed",
            Self::Origin => "client data origin is not the owner origin",
            Self::RpIdHash => "authenticator RP ID hash is wrong",
            Self::ClientDataType => "client data type is wrong for the ceremony",
            Self::Challenge => "client data challenge is not the host challenge",
            Self::CrossOrigin => "client data reports a cross-origin context",
            Self::UserPresence => "authenticator did not assert user presence",
            Self::UserVerification => "authenticator did not assert user verification",
            Self::AttestationFormat => "attestation is not the closed none format",
            Self::Algorithm => "credential algorithm is not ES256",
            Self::CoseKey => "credential public key is not the closed ES256 key",
            Self::Extensions => "authenticator extensions are invalid",
            Self::Signature => "assertion signature is invalid",
            Self::CredentialMismatch => "credential ID is not the expected credential",
            Self::UserHandleMismatch => "user handle does not match the stored handle",
            Self::CounterRegression => "assertion counter did not advance",
            Self::BackupFlags => "authenticator backup flags are inconsistent",
            Self::PrfMalformed => "PRF fields are malformed",
            Self::PrfAbsent => "required PRF result is absent",
        }
    }
}

impl fmt::Display for VerificationReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message())
    }
}
