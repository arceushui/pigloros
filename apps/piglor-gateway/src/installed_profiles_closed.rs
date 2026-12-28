//! Non-Linux builds have no deployment trust state, so no execution profile is
//! installed.

use crate::{mode_profile::GatewayModeBindingV1, Gateway};

impl Gateway {
    /// This Gateway, unchanged.
    pub(crate) const fn with_release_profiles(self, _mode: &GatewayModeBindingV1) -> Self {
        self
    }
}
