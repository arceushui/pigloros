use pos_core::CoreError;

use super::error::{AtomicCommitFailureV1, CommunityPluginHostErrorV1};
use crate::{PluginAvailabilityV1, RuntimeError};

#[must_use]
pub const fn quarantine_for(error: CommunityPluginHostErrorV1) -> Option<PluginAvailabilityV1> {
    use CommunityPluginHostErrorV1 as Error;
    match error {
        Error::ComponentTrap { .. } => Some(PluginAvailabilityV1::Trapped),
        Error::FuelExhausted
        | Error::MemoryLimitExceeded
        | Error::HostCallLimitExceeded
        | Error::OutputLimitExceeded => Some(PluginAvailabilityV1::ResourceExhausted),
        Error::ArtifactRevoked { .. } => Some(PluginAvailabilityV1::Revoked),
        Error::WorkerCrashed => Some(PluginAvailabilityV1::Unavailable),
        Error::InvalidManifest
        | Error::InvalidBundleContent { .. }
        | Error::ArtifactTrustDenied { .. }
        | Error::IncompatibleAbi
        | Error::MissingFeature { .. }
        | Error::CapabilityDenied { .. }
        | Error::InvalidInvocation
        | Error::InvalidGuestOutput
        | Error::UnsupportedSchema
        | Error::StateMigrationFailed
        | Error::GuestDeclaredFailure
        | Error::DeterministicDeadlineExceeded
        | Error::OperationalWatchdogStop
        | Error::AtomicCommitFailed { .. } => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PassFailureV1 {
    Host(CommunityPluginHostErrorV1),
    InDoubt,
    Unrelated,
}

#[must_use]
pub const fn classify_pass_failure(error: &RuntimeError) -> PassFailureV1 {
    match error {
        RuntimeError::CommunityPlugin(host) => PassFailureV1::Host(*host),
        RuntimeError::ScheduledPassNotAdmitted(_) | RuntimeError::DependencyDeclaration(_) => {
            PassFailureV1::Host(commit_failed(
                AtomicCommitFailureV1::DeterministicTypedResult,
            ))
        }
        RuntimeError::Store(CoreError::StorageOutcomeUnknown(_)) => PassFailureV1::InDoubt,
        RuntimeError::Store(_) => {
            PassFailureV1::Host(commit_failed(AtomicCommitFailureV1::Operational))
        }
        _ => PassFailureV1::Unrelated,
    }
}

const fn commit_failed(failure: AtomicCommitFailureV1) -> CommunityPluginHostErrorV1 {
    CommunityPluginHostErrorV1::AtomicCommitFailed { failure }
}
