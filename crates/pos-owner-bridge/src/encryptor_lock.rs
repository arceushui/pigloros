use crate::{BridgeError, UnavailableCode};

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub mod linux;
pub mod state_dir;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetOs {
    Linux,
    Windows,
    Other,
}

pub const HOST_TARGET_OS: TargetOs = if cfg!(target_os = "linux") {
    TargetOs::Linux
} else if cfg!(windows) {
    TargetOs::Windows
} else {
    TargetOs::Other
};

/// # Errors
/// Returns `Unavailable(PlatformUnsupported)` for every target other than
/// Linux and Windows. Success selects a platform profile only; it neither
/// admits a ledger nor activates subject encryption.
pub const fn nonce_ledger_support(target: TargetOs) -> Result<(), BridgeError> {
    match target {
        TargetOs::Linux | TargetOs::Windows => Ok(()),
        TargetOs::Other => Err(BridgeError::Unavailable(
            UnavailableCode::PlatformUnsupported,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{nonce_ledger_support, TargetOs, HOST_TARGET_OS};
    use crate::{BridgeError, UnavailableCode};

    #[test]
    fn linux_and_windows_support_the_nonce_ledger_and_encryptor_lock() {
        assert_eq!(nonce_ledger_support(TargetOs::Linux), Ok(()));
        assert_eq!(nonce_ledger_support(TargetOs::Windows), Ok(()));
        assert_eq!(
            nonce_ledger_support(TargetOs::Other),
            Err(BridgeError::Unavailable(
                UnavailableCode::PlatformUnsupported
            ))
        );
        #[cfg(target_os = "linux")]
        assert_eq!(HOST_TARGET_OS, TargetOs::Linux);
        #[cfg(windows)]
        assert_eq!(HOST_TARGET_OS, TargetOs::Windows);
        #[cfg(not(any(target_os = "linux", windows)))]
        assert_eq!(HOST_TARGET_OS, TargetOs::Other);
    }
}
