//! Trigger eligibility: a pure function from a closed
//! cause to an eligible trigger code.
//!
//! Classification maps a failed or refused pass's `gates[i].launch_failure`,
//! a [`PassFailureV1`], or a restart-composition fact to one
//! [`FallbackTriggerCauseV1`]. It never reads a pass, handle or registry.

use pos_core::community_lifecycle::CommunityTrapAdjudicationV1;
use pos_core::{FallbackActivationOriginV1, FallbackTriggerBasisV1, FallbackTriggerCodeV1 as Code};

use crate::community_plugin_host::{CommunityPluginHostErrorV1, PassFailureV1};

use self::FallbackTriggerCauseV1 as Cause;

/// The closed failure cause a fallback trigger is classified from.
///
/// Its `u16` code is the cause code of `trigger_basis`. Only the causes the
/// classifier maps to a code can ever be recorded; the others exist so that
/// every observed failure has a cause and the never-eligible list is explicit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum FallbackTriggerCauseV1 {
    /// `MissingImplementation` during restart composition: code 1.
    MissingImplementation = 1,
    /// `InvalidManifest`: never eligible.
    InvalidManifest = 2,
    /// `ArtifactTrustDenied`, every basis including `TrustStateUnavailable`: never eligible.
    ArtifactTrustDenied = 3,
    /// `ArtifactRevoked`, every basis: code 4.
    ArtifactRevoked = 4,
    /// `IncompatibleAbi`: never eligible.
    IncompatibleAbi = 5,
    /// `MissingFeature`: never eligible.
    MissingFeature = 6,
    /// `CapabilityDenied`: never eligible.
    CapabilityDenied = 7,
    /// `InvalidInvocation`: never eligible.
    InvalidInvocation = 8,
    /// `InvalidGuestOutput`: never eligible.
    InvalidGuestOutput = 9,
    /// `UnsupportedSchema`: never eligible.
    UnsupportedSchema = 10,
    /// `StateMigrationFailed`: never eligible.
    StateMigrationFailed = 11,
    /// `GuestDeclaredFailure`: never eligible.
    GuestDeclaredFailure = 12,
    /// `ComponentTrap` as a host error, with no admitted reproduction: not eligible.
    ComponentTrapUnverified = 13,
    /// `ComponentTrap` with an admitted reproduction: code 2.
    ComponentTrapReproduced = 14,
    /// `WorkerCrashed`: code 5, which an entry opts into through its triggers.
    WorkerCrashed = 15,
    /// `FuelExhausted`: code 3.
    FuelExhausted = 16,
    /// `MemoryLimitExceeded`: code 3.
    MemoryLimitExceeded = 17,
    /// `HostCallLimitExceeded`: code 3.
    HostCallLimitExceeded = 18,
    /// `OutputLimitExceeded`: code 3.
    OutputLimitExceeded = 19,
    /// `DeterministicDeadlineExceeded`, which V1 never produces: never eligible.
    DeterministicDeadlineExceeded = 20,
    /// The wall-time watchdog (`OperationalWatchdogStop`): never eligible.
    OperationalWatchdogStop = 21,
    /// `AtomicCommitFailed`, either class: never eligible.
    AtomicCommitFailed = 22,
    /// An in-doubt store outcome: never eligible; it waits for recovery.
    InDoubt = 23,
    /// A later pass's `Composition(ImplementationUnavailable)`: never a source.
    ImplementationUnavailable = 24,
    /// An `Incompatible` or `Unpinned` implementation, or an order or mode
    /// mismatch: misconfiguration or possible tampering, never eligible.
    CompositionMismatch = 25,
    /// Not a community host failure: authority, consent, knowledge,
    /// erasure-fence and capability refusals, approver denials, proposal
    /// rejections, `NoAction`, `ProviderUnavailable` and every other host
    /// error (`PassFailureV1::Unrelated`). Never eligible.
    Unrelated = 26,
    /// A failure of the composition boundary transaction itself: never eligible.
    BoundaryTransactionFailed = 27,
}

/// The cause of each community host error, keyed by its closed name.
///
/// `ComponentTrap` is listed with its unverified cause: a host error never
/// claims that a trap was reproduced.
///
/// A table keeps the lookup within the complexity bound: one match arm per
/// distinct cause would exceed it. This module's public integration test
/// guards it with two exhaustive `match`es with no wildcard arm: one gives
/// every variant a distinct index and one its expected cause. A new variant
/// therefore fails to compile until both are extended, and the test then fails
/// until a sample of it classifies through this table to its expected cause.
///
/// A variant whose cause is `Unrelated` is listed too, although the lookup
/// would also classify an unlisted name as `Unrelated`. The unit tests of the
/// parent module therefore require exactly one row for the name of every
/// variant in their own hand-kept list, and no other row, so a missing,
/// misspelled or stale row fails there. That list is not compiler-checked:
/// the exhaustive matches of the public integration test are what force a
/// new variant to be noticed.
pub(super) const HOST_CAUSES: [(&str, Cause); 21] = [
    ("InvalidManifest", Cause::InvalidManifest),
    ("InvalidBundleContent", Cause::Unrelated),
    ("ArtifactTrustDenied", Cause::ArtifactTrustDenied),
    ("ArtifactRevoked", Cause::ArtifactRevoked),
    ("IncompatibleAbi", Cause::IncompatibleAbi),
    ("MissingFeature", Cause::MissingFeature),
    ("CapabilityDenied", Cause::CapabilityDenied),
    ("InvalidInvocation", Cause::InvalidInvocation),
    ("InvalidGuestOutput", Cause::InvalidGuestOutput),
    ("UnsupportedSchema", Cause::UnsupportedSchema),
    ("StateMigrationFailed", Cause::StateMigrationFailed),
    ("GuestDeclaredFailure", Cause::GuestDeclaredFailure),
    ("ComponentTrap", Cause::ComponentTrapUnverified),
    ("WorkerCrashed", Cause::WorkerCrashed),
    ("FuelExhausted", Cause::FuelExhausted),
    ("MemoryLimitExceeded", Cause::MemoryLimitExceeded),
    ("HostCallLimitExceeded", Cause::HostCallLimitExceeded),
    ("OutputLimitExceeded", Cause::OutputLimitExceeded),
    (
        "DeterministicDeadlineExceeded",
        Cause::DeterministicDeadlineExceeded,
    ),
    ("OperationalWatchdogStop", Cause::OperationalWatchdogStop),
    ("AtomicCommitFailed", Cause::AtomicCommitFailed),
];

/// Every eligible cause and its trigger code. Every other cause is never eligible.
const ELIGIBLE: [(Cause, Code); 8] = [
    (Cause::MissingImplementation, Code::MissingImplementation),
    (Cause::ComponentTrapReproduced, Code::ComponentTrap),
    (Cause::FuelExhausted, Code::ResourceLimit),
    (Cause::MemoryLimitExceeded, Code::ResourceLimit),
    (Cause::HostCallLimitExceeded, Code::ResourceLimit),
    (Cause::OutputLimitExceeded, Code::ResourceLimit),
    (Cause::ArtifactRevoked, Code::ArtifactRevoked),
    (Cause::WorkerCrashed, Code::WorkerCrashed),
];

impl FallbackTriggerCauseV1 {
    /// Every cause, in ascending code order.
    pub const ALL: [Self; 27] = [
        Self::MissingImplementation,
        Self::InvalidManifest,
        Self::ArtifactTrustDenied,
        Self::ArtifactRevoked,
        Self::IncompatibleAbi,
        Self::MissingFeature,
        Self::CapabilityDenied,
        Self::InvalidInvocation,
        Self::InvalidGuestOutput,
        Self::UnsupportedSchema,
        Self::StateMigrationFailed,
        Self::GuestDeclaredFailure,
        Self::ComponentTrapUnverified,
        Self::ComponentTrapReproduced,
        Self::WorkerCrashed,
        Self::FuelExhausted,
        Self::MemoryLimitExceeded,
        Self::HostCallLimitExceeded,
        Self::OutputLimitExceeded,
        Self::DeterministicDeadlineExceeded,
        Self::OperationalWatchdogStop,
        Self::AtomicCommitFailed,
        Self::InDoubt,
        Self::ImplementationUnavailable,
        Self::CompositionMismatch,
        Self::Unrelated,
        Self::BoundaryTransactionFailed,
    ];

    /// Return the `trigger_basis` cause code.
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Return the cause with this code, if V1 defines one.
    #[must_use]
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|cause| cause.code() == code)
    }

    /// The cause of one community host error.
    ///
    /// Every `ComponentTrap` is `ComponentTrapUnverified`, which is never
    /// eligible: a host error carries no reproduction evidence.
    #[must_use]
    pub fn from_host_error(error: CommunityPluginHostErrorV1) -> Self {
        HOST_CAUSES
            .iter()
            .find(|(name, _)| *name == error.name())
            .map_or(Self::Unrelated, |(_, cause)| *cause)
    }

    /// The cause to record for a trap the caller has adjudicated:
    /// `ComponentTrapReproduced`.
    ///
    /// This checks nothing and proves nothing. A CTJ1 value shows only that its
    /// fields are well formed, anyone can construct one, and this cause can
    /// also be named directly or decoded from its code. Before calling, the
    /// caller must read the record from the owner store, which may admit it
    /// only when its re-execution trap class equals the coordinate's, and check
    /// that it matches the current quarantine revision and is neither withdrawn
    /// nor consumed. The parameter only makes the call site name the record it
    /// relies on.
    #[must_use]
    pub const fn from_adjudicated_trap(_adjudication: &CommunityTrapAdjudicationV1) -> Self {
        Self::ComponentTrapReproduced
    }

    /// The cause of one classified scheduled-pass failure.
    #[must_use]
    pub fn from_pass_failure(failure: PassFailureV1) -> Self {
        match failure {
            PassFailureV1::Host(error) => Self::from_host_error(error),
            PassFailureV1::InDoubt => Self::InDoubt,
            PassFailureV1::Unrelated => Self::Unrelated,
        }
    }

    /// The `trigger_basis` that records this cause with `origin`.
    #[must_use]
    pub const fn basis(self, origin: FallbackActivationOriginV1) -> FallbackTriggerBasisV1 {
        FallbackTriggerBasisV1 {
            cause: self.code(),
            origin,
        }
    }
}

/// The trigger code `cause` is eligible for, or `None` when it never is.
///
/// A pure function of the closed cause: codes 1, 3 and
/// 4 are eligible, code 2 only for a reproduced trap, and code 5 for a worker
/// crash. Whether an entry acts on a code is its declared trigger list; see
/// [`declared_fallback_trigger_v1`].
#[must_use]
pub fn classify_fallback_trigger_v1(cause: FallbackTriggerCauseV1) -> Option<Code> {
    ELIGIBLE
        .iter()
        .find(|(eligible, _)| *eligible == cause)
        .map(|(_, code)| *code)
}

/// The trigger code `cause` fires for an entry whose declared triggers are
/// `triggers`, or `None`.
///
/// Every code is opt-in through the entry's DFP1 trigger list; code 5
/// (`WorkerCrashed`) fires only for an entry that declares it.
#[must_use]
pub fn declared_fallback_trigger_v1(
    cause: FallbackTriggerCauseV1,
    triggers: &[Code],
) -> Option<Code> {
    classify_fallback_trigger_v1(cause).filter(|code| triggers.contains(code))
}
