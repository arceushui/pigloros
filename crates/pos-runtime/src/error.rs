use pos_core::ids::{PluginId, TimelineId};
use pos_core::{ActionRejected, ConsentError, ErasureContainmentErrorV1};
use thiserror::Error;

/// Closed failure classes for an installed World Live backend.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum WorldInstallationErrorV1 {
    #[error("unsupported Live platform")]
    UnsupportedPlatform,
    #[error("unsupported World profile")]
    UnsupportedProfile,
    #[error("unsupported World backend factory")]
    UnsupportedFactory,
    #[error("process image could not be opened")]
    MeasurementOpenFailed,
    #[error("process image could not be read")]
    MeasurementReadFailed,
    #[error("process image metadata could not be read")]
    MeasurementMetadataFailed,
    #[error("process image is empty")]
    MeasurementEmpty,
    #[error("process image changed during measurement")]
    MeasurementChanged,
    #[error("retained World configuration is missing")]
    RetainedConfigMissing,
    #[error("retained World configuration is malformed")]
    RetainedConfigMalformed,
    #[error("retained World configuration is ambiguous")]
    RetainedConfigAmbiguous,
    #[error("retained World configuration is out of order")]
    RetainedConfigOutOfOrder,
    #[error("World backend ID differs from the installed backend")]
    BackendIdMismatch,
    #[error("World backend version differs from the installed backend")]
    BackendVersionMismatch,
    #[error("World backend digest differs from the installed backend")]
    BackendDigestMismatch,
    #[error("World profile differs from the installed profile")]
    ProfileMismatch,
}

/// Who refused a proposed action (ADR-141 §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionRejectionOriginV1 {
    /// The registry's own structural checks before any approver runs.
    Registry,
    /// The owning Plugin's `ActionApprover` returned `Err`.
    Approver,
    /// The registry refused the approver's draft.
    ApprovedOutput,
}

impl ActionRejectionOriginV1 {
    /// The submission error for `reason`, attributed to this origin.
    pub(crate) const fn action_submission_rejection(
        self,
        reason: ActionRejected,
    ) -> ActionSubmissionError {
        ActionSubmissionError::Rejected {
            origin: self,
            reason,
        }
    }
}

/// Closed result of one Timeline-bound proposed-action admission.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ActionSubmissionError {
    /// The registry, the owning approver, or the approved-output check rejected the action.
    #[error("{origin:?} rejected the action: {reason}")]
    Rejected {
        /// Who refused the action.
        origin: ActionRejectionOriginV1,
        /// The closed ADR-057 rejection.
        reason: ActionRejected,
    },
    /// No host-owned erasure gate was installed for the action boundary.
    #[error("proposed action requires a host-bound erasure containment gate")]
    ErasureOperationUnavailable,
    /// The installed erasure fence rejected the action before Plugin invocation.
    #[error(transparent)]
    ErasureContainment(#[from] ErasureContainmentErrorV1),
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error(transparent)]
    ManifestRegistration(#[from] crate::ManifestRegistrationErrorV1),
    #[error(transparent)]
    ManifestSlot(#[from] crate::ManifestSlotErrorV1),
    /// An output-admission failure. `From` remaps
    /// [`crate::OutputAdmissionErrorV1::Composition`] to
    /// [`RuntimeError::Composition`], so a conversion never wraps it here.
    #[error(transparent)]
    OutputAdmission(crate::OutputAdmissionErrorV1),
    #[error(transparent)]
    WorldInstallation(#[from] WorldInstallationErrorV1),

    #[error(transparent)]
    Composition(#[from] crate::PluginCompositionErrorV1),

    #[error("plugin '{name}' (id={id}) is already registered")]
    DuplicatePlugin { id: PluginId, name: String },

    #[error("unknown event type '{0}' — no plugin owns this schema")]
    UnknownEventType(String),

    #[error("payload validation failed for event type '{event_type}': {reason}")]
    InvalidPayload { event_type: String, reason: String },

    #[error("plugin '{name}' has no driver but was asked to step")]
    NoDriver { name: String },

    #[error("driver '{name}' panicked; its Tick Boundary was aborted")]
    DriverPanicked { name: String },

    #[error("driver '{name}' panicked while aborting; its Tick Boundary was discarded")]
    DriverAbortPanicked { name: String },

    #[error("driver '{name}' panicked while committing; the runtime is faulted")]
    DriverCommitPanicked { name: String },

    #[error("driver '{name}' panicked while restoring; the runtime is faulted")]
    DriverRestorePanicked { name: String },

    #[error("driver '{name}' panicked during Fork handoff; the runtime is faulted")]
    DriverForkPanicked { name: String },

    #[error("driver '{name}' panicked during Fork handoff and child rollback failed: {source}")]
    DriverForkRollbackFailed {
        name: String,
        source: pos_core::CoreError,
    },

    #[error(
        "driver '{driver}' exceeded its deterministic resource budget: requested={requested}, limit={limit}"
    )]
    ResourceExhausted {
        driver: String,
        requested: u64,
        limit: u64,
    },

    #[error("plugin '{name}' capability mismatch: {reason}")]
    CapabilityMismatch { name: String, reason: String },

    #[error("plugin '{name}' cannot claim core-owned geographic event type '{event_type}'")]
    ReservedGeographicEventType { name: String, event_type: String },

    #[error("driver emitted core-owned geographic event type '{event_type}'")]
    GeographicDraft { event_type: String },

    #[error("driver emitted host-owned event type '{event_type}'")]
    ReservedHostDraft { event_type: String },

    #[error("plugin '{name}' cannot claim host-owned event type '{event_type}'")]
    ReservedHostEventType { name: String, event_type: String },

    #[error("plugin '{name}' cannot claim Gateway-owned consent event type '{event_type}'")]
    ReservedConsentEventType { name: String, event_type: String },

    #[error("driver emitted Gateway-owned consent event type '{event_type}'")]
    ConsentDraft { event_type: String },

    #[error("protected operation requires a host-bound consent authority")]
    ConsentOperationUnavailable,

    #[error("protected operation requires a host-bound erasure containment gate")]
    ErasureOperationUnavailable,

    #[error("protected operation failed its consent fence: {0}")]
    Consent(ConsentError),

    #[error("protected operation failed its erasure containment fence: {0}")]
    ErasureContainment(ErasureContainmentErrorV1),

    #[error("participant observation authority failed closed: {0}")]
    Authority(#[from] pos_core::AuthorityErrorV1),

    #[error("participant-authorized Driver work requires a fresh authority fence")]
    AuthorityFenceRequired,

    #[error(transparent)]
    ScheduledProfile(#[from] crate::ScheduledProfileErrorV1),

    #[error("scheduled admission authority persistence failed closed: {0}")]
    AuthorityPersistence(pos_core::AuthorityPersistenceErrorV1),

    #[error("scheduled pass admission basis is invalid: {0}")]
    PipelineContract(pos_core::PipelineContractErrorV1),

    #[error("scheduled pass was not admitted: {}", outcome_name(.0))]
    ScheduledPassNotAdmitted(Box<pos_core::PipelineOutcomeV1>),

    #[error("no scheduled pass admission is in doubt")]
    NoScheduledAdmissionInDoubt,

    /// The factual dependency declaration of a pass could not be built or
    /// checked, so nothing was submitted to the store (ADR-064 Revision 3,
    /// R3.8.2).
    #[error(transparent)]
    DependencyDeclaration(pos_core::FactualDependencyErrorV1),

    #[error(
        "driver '{driver}' cadence overflow: previous={previous_ns}ns, interval={interval_ns}ns"
    )]
    CadenceOverflow {
        driver: String,
        previous_ns: u128,
        interval_ns: u128,
    },

    #[error("driver '{driver}' requires a snapshot anchor")]
    MissingSnapshotAnchor { driver: String },

    #[error("snapshot Timeline mismatch: expected {expected}, got {actual}")]
    SnapshotTimelineMismatch {
        expected: TimelineId,
        actual: TimelineId,
    },

    #[error("an anchored Driver step is already pending")]
    PendingDriverStep,

    #[error("nonempty Driver output must be appended before the step can be committed")]
    UnappendedDriverOutput,

    #[error("driver '{driver}' must be fresh before recovery")]
    DriverRecoveryNotFresh { driver: String },

    #[error("driver '{driver}' committed tick exceeds the V1 range")]
    DriverTickOverflow { driver: String },

    #[error("invalid driver recovery evidence: {reason}")]
    InvalidRecoveryEvidence { reason: &'static str },

    /// A community Plugin host failure (ADR-061), the registry's only error
    /// channel for the closed typed host error.
    #[error(transparent)]
    CommunityPlugin(#[from] crate::community_plugin_host::CommunityPluginHostErrorV1),

    /// A refusal of the ADR-119 registry swap seams.
    #[error(transparent)]
    FallbackSwap(#[from] crate::FallbackSwapRefusalV1),

    #[error("store error: {0}")]
    Store(#[from] pos_core::CoreError),

    #[error("recorder mode mismatch: expected {expected}, got {got}")]
    ModeMismatch { expected: String, got: String },

    #[error("driver '{driver}' refused in a Fork pass: {reason}")]
    ForkPassRefused {
        driver: String,
        reason: &'static str,
    },
}

/// A composition failure found while building an output binding is the same
/// closed composition error on every registration path (ADR-024 Revision 1).
impl From<crate::OutputAdmissionErrorV1> for RuntimeError {
    fn from(error: crate::OutputAdmissionErrorV1) -> Self {
        match error {
            crate::OutputAdmissionErrorV1::Composition(error) => Self::Composition(error),
            error => Self::OutputAdmission(error),
        }
    }
}

/// The name of each outcome kind, indexed by
/// [`pos_core::PipelineOutcomeKindV1`]. Its length is the kind count; the
/// oracle test `every_outcome_kind_routes_through_the_name_table` fails to
/// compile until a new outcome is named here.
const OUTCOME_NAMES: [&str; pos_core::PipelineOutcomeKindV1::COUNT] = [
    "Rejected",
    "InvalidObservation",
    "AuthorityRevoked",
    "AuthorityExpired",
    "PolicyIndeterminate",
    "ResourceExhausted",
    "InvalidPluginResult",
    "InvalidProviderResult",
    "DomainConflict",
    "AdmissionConflict",
    "Committed",
    "RecoveredDuplicate",
    "InvalidDependencyDeclaration",
    "DependencySetExhausted",
    "ModeBindingStale",
];

/// Name only the outcome discriminant so a rendered error never carries
/// receipt data such as Event identities or digests.
fn outcome_name(outcome: &pos_core::PipelineOutcomeV1) -> &'static str {
    kind_name(outcome.kind())
}

const _: () = assert!(OUTCOME_NAMES.len() == pos_core::PipelineOutcomeKindV1::COUNT);

/// The name of one outcome kind; a kind past the table is `Unclassified`,
/// never a success name.
fn kind_name(kind: pos_core::PipelineOutcomeKindV1) -> &'static str {
    OUTCOME_NAMES
        .get(kind as usize)
        .copied()
        .unwrap_or("Unclassified")
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use pos_core::ids::{PluginId, TimelineId};

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn duplicate_plugin_displays() {
        let e = RuntimeError::DuplicatePlugin {
            id: PluginId::new(),
            name: "my-plugin".to_owned(),
        };
        assert!(e.to_string().contains("my-plugin"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn unknown_event_type_displays() {
        let e = RuntimeError::UnknownEventType("world.unknown".to_owned());
        assert!(e.to_string().contains("world.unknown"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn invalid_payload_displays() {
        let e = RuntimeError::InvalidPayload {
            event_type: "agent.action".to_owned(),
            reason: "missing required field".to_owned(),
        };
        assert!(e.to_string().contains("agent.action"));
        assert!(e.to_string().contains("missing required field"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn no_driver_displays() {
        let e = RuntimeError::NoDriver {
            name: "static-plugin".to_owned(),
        };
        assert!(e.to_string().contains("static-plugin"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn driver_panicked_displays() {
        let error = RuntimeError::DriverPanicked {
            name: "unstable".to_owned(),
        };
        assert!(error.to_string().contains("unstable"));
        assert!(error.to_string().contains("aborted"));
    }

    #[test]
    fn resource_exhausted_displays() {
        let error = RuntimeError::ResourceExhausted {
            driver: "bounded".to_owned(),
            requested: 11,
            limit: 10,
        };
        assert!(error.to_string().contains("bounded"));
        assert!(error.to_string().contains("requested=11"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn capability_mismatch_displays() {
        let e = RuntimeError::CapabilityMismatch {
            name: "agent".to_owned(),
            reason: "has_driver=true but no driver provided".to_owned(),
        };
        assert!(e.to_string().contains("agent"));
        assert!(e.to_string().contains("has_driver"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn reserved_geographic_event_type_displays() {
        let error = RuntimeError::ReservedGeographicEventType {
            name: "malicious".to_owned(),
            event_type: pos_core::GEOGRAPHIC_EVENT_TYPE.to_owned(),
        };
        assert!(error.to_string().contains("core-owned"));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn mode_mismatch_displays() {
        let e = RuntimeError::ModeMismatch {
            expected: "Live".to_owned(),
            got: "Replay".to_owned(),
        };
        assert!(e.to_string().contains("Live"));
        assert!(e.to_string().contains("Replay"));
    }

    /// The exhaustive oracle of the name table: a new outcome kind fails to
    /// compile here until it is named.
    const fn oracle_name(kind: pos_core::PipelineOutcomeKindV1) -> &'static str {
        use pos_core::PipelineOutcomeKindV1 as Kind;
        match kind {
            Kind::Rejected => "Rejected",
            Kind::InvalidObservation => "InvalidObservation",
            Kind::AuthorityRevoked => "AuthorityRevoked",
            Kind::AuthorityExpired => "AuthorityExpired",
            Kind::PolicyIndeterminate => "PolicyIndeterminate",
            Kind::ResourceExhausted => "ResourceExhausted",
            Kind::InvalidPluginResult => "InvalidPluginResult",
            Kind::InvalidProviderResult => "InvalidProviderResult",
            Kind::DomainConflict => "DomainConflict",
            Kind::AdmissionConflict => "AdmissionConflict",
            Kind::Committed => "Committed",
            Kind::RecoveredDuplicate => "RecoveredDuplicate",
            Kind::InvalidDependencyDeclaration => "InvalidDependencyDeclaration",
            Kind::DependencySetExhausted => "DependencySetExhausted",
            Kind::ModeBindingStale => "ModeBindingStale",
        }
    }

    /// The exhaustive successor of each variant, `None` after the last: a new
    /// variant fails to compile here until it joins the walk.
    const fn next_kind(
        variant: pos_core::PipelineOutcomeKindV1,
    ) -> Option<pos_core::PipelineOutcomeKindV1> {
        match variant {
            pos_core::PipelineOutcomeKindV1::Rejected => {
                Some(pos_core::PipelineOutcomeKindV1::InvalidObservation)
            }
            pos_core::PipelineOutcomeKindV1::InvalidObservation => {
                Some(pos_core::PipelineOutcomeKindV1::AuthorityRevoked)
            }
            pos_core::PipelineOutcomeKindV1::AuthorityRevoked => {
                Some(pos_core::PipelineOutcomeKindV1::AuthorityExpired)
            }
            pos_core::PipelineOutcomeKindV1::AuthorityExpired => {
                Some(pos_core::PipelineOutcomeKindV1::PolicyIndeterminate)
            }
            pos_core::PipelineOutcomeKindV1::PolicyIndeterminate => {
                Some(pos_core::PipelineOutcomeKindV1::ResourceExhausted)
            }
            pos_core::PipelineOutcomeKindV1::ResourceExhausted => {
                Some(pos_core::PipelineOutcomeKindV1::InvalidPluginResult)
            }
            pos_core::PipelineOutcomeKindV1::InvalidPluginResult => {
                Some(pos_core::PipelineOutcomeKindV1::InvalidProviderResult)
            }
            pos_core::PipelineOutcomeKindV1::InvalidProviderResult => {
                Some(pos_core::PipelineOutcomeKindV1::DomainConflict)
            }
            pos_core::PipelineOutcomeKindV1::DomainConflict => {
                Some(pos_core::PipelineOutcomeKindV1::AdmissionConflict)
            }
            pos_core::PipelineOutcomeKindV1::AdmissionConflict => {
                Some(pos_core::PipelineOutcomeKindV1::Committed)
            }
            pos_core::PipelineOutcomeKindV1::Committed => {
                Some(pos_core::PipelineOutcomeKindV1::RecoveredDuplicate)
            }
            pos_core::PipelineOutcomeKindV1::RecoveredDuplicate => {
                Some(pos_core::PipelineOutcomeKindV1::InvalidDependencyDeclaration)
            }
            pos_core::PipelineOutcomeKindV1::InvalidDependencyDeclaration => {
                Some(pos_core::PipelineOutcomeKindV1::DependencySetExhausted)
            }
            pos_core::PipelineOutcomeKindV1::DependencySetExhausted => {
                Some(pos_core::PipelineOutcomeKindV1::ModeBindingStale)
            }
            pos_core::PipelineOutcomeKindV1::ModeBindingStale => None,
        }
    }

    #[test]
    fn every_outcome_kind_routes_through_the_name_table() {
        let mut walked = 0;
        let mut last = pos_core::PipelineOutcomeKindV1::Rejected;
        let mut current = Some(pos_core::PipelineOutcomeKindV1::Rejected);
        while let Some(variant) = current {
            assert_eq!(variant as usize, walked);
            assert_eq!(kind_name(variant), oracle_name(variant));
            last = variant;
            walked += 1;
            current = next_kind(variant);
        }
        assert_eq!(walked, pos_core::PipelineOutcomeKindV1::COUNT);
        assert_eq!(last as usize, pos_core::PipelineOutcomeKindV1::COUNT - 1);
    }

    #[test]
    fn the_dependency_outcomes_are_named_by_their_discriminant() {
        use pos_core::PipelineOutcomeV1;

        for (outcome, name) in [
            (
                PipelineOutcomeV1::InvalidDependencyDeclaration,
                "InvalidDependencyDeclaration",
            ),
            (
                PipelineOutcomeV1::DependencySetExhausted,
                "DependencySetExhausted",
            ),
            (PipelineOutcomeV1::ModeBindingStale, "ModeBindingStale"),
        ] {
            assert_eq!(
                RuntimeError::ScheduledPassNotAdmitted(Box::new(outcome)).to_string(),
                format!("scheduled pass was not admitted: {name}")
            );
        }
    }

    #[test]
    fn a_community_host_error_is_carried_verbatim() {
        use crate::community_plugin_host::CommunityPluginHostErrorV1;

        let error = RuntimeError::from(CommunityPluginHostErrorV1::WorkerCrashed);
        assert_eq!(error.to_string(), "community Plugin worker crashed");
        assert!(matches!(
            error,
            RuntimeError::CommunityPlugin(CommunityPluginHostErrorV1::WorkerCrashed)
        ));
    }

    #[test]
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn anchored_driver_errors_report_only_host_owned_context() {
        let expected = TimelineId::new();
        let actual = TimelineId::new();
        let missing = RuntimeError::MissingSnapshotAnchor {
            driver: "provider-agent".to_owned(),
        };
        let mismatch = RuntimeError::SnapshotTimelineMismatch { expected, actual };
        let pending = RuntimeError::PendingDriverStep;
        let overflow = RuntimeError::DriverTickOverflow {
            driver: "provider-agent".to_owned(),
        };

        assert_eq!(
            missing.to_string(),
            "driver 'provider-agent' requires a snapshot anchor"
        );
        assert_eq!(
            mismatch.to_string(),
            format!("snapshot Timeline mismatch: expected {expected}, got {actual}")
        );
        assert_eq!(
            pending.to_string(),
            "an anchored Driver step is already pending"
        );
        assert_eq!(
            overflow.to_string(),
            "driver 'provider-agent' committed tick exceeds the V1 range"
        );
    }
}
