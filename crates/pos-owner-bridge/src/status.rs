use crate::{BridgeError, QuarantineCode, UnavailableCode};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BridgeStatus {
    Ready,
    Busy,
    Quarantined(QuarantineCode),
    Unavailable(UnavailableCode),
}

impl BridgeStatus {
    /// # Errors
    ///
    /// Returns the quarantine or unavailability that refuses the ceremony; a running ceremony
    /// refuses with `Unavailable(InterfaceUnavailable)`.
    pub const fn admission(self) -> Result<(), BridgeError> {
        match self {
            Self::Ready => Ok(()),
            Self::Busy => Err(BridgeError::Unavailable(
                UnavailableCode::InterfaceUnavailable,
            )),
            Self::Quarantined(code) => Err(BridgeError::Quarantine(code)),
            Self::Unavailable(code) => Err(BridgeError::Unavailable(code)),
        }
    }

    #[must_use]
    pub const fn after(error: Option<BridgeError>) -> Self {
        match error {
            Some(BridgeError::Unavailable(
                code @ (UnavailableCode::LoopbackChanged
                | UnavailableCode::AssetIntegrity
                | UnavailableCode::GenerationExhausted),
            )) => Self::Unavailable(code),
            Some(BridgeError::Quarantine(code)) => Self::Quarantined(code),
            _ => Self::Ready,
        }
    }

    #[must_use]
    pub const fn after_restart(error: Option<BridgeError>) -> Self {
        match error {
            Some(BridgeError::Unavailable(code)) => Self::Unavailable(code),
            other => Self::after(other),
        }
    }
}
