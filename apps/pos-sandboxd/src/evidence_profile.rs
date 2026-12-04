//! Shared selection of the evidence encoder for one admitted profile.

use pos_reference::sandbox_provider_protocol::AttemptEvidenceProfile;

pub(crate) fn choose<T>(
    profile: AttemptEvidenceProfile,
    historical: impl FnOnce() -> T,
    systemd_terminal_hold: impl FnOnce() -> T,
) -> T {
    match profile {
        AttemptEvidenceProfile::Historical => historical(),
        AttemptEvidenceProfile::SystemdTerminalHold => systemd_terminal_hold(),
    }
}
