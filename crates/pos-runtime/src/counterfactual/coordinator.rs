//! Counterfactual admission through the first atomic Tick boundary.
//!
//! [`CounterfactualCoordinatorV1`] is the core `CounterfactualCoordinator`
//! admission slice. It borrows the Event Store that holds the host-only
//! [`CounterfactualStorePortV1`] capability for one command; no Driver, Plugin,
//! provider, or evaluator can reach that port through it. One call to
//! [`CounterfactualCoordinatorV1::admit`] validates, in this order, and
//! returns the first closed safe error:
//!
//! 1. the CFP1 [`CounterfactualPlanV1`] (bounds, Interventions, descriptors,
//!    and plan digest);
//! 2. the host-declared Fork append authority, which selects how the commit
//!    below is made: a Generic Fork through the recording port, or a
//!    classified Fork through the classified commit under authority lent by
//!    the host's [`CounterfactualClassifiedSourceResolverV1`];
//! 3. the authority and consent decision of every Intervention, in plan
//!    order, through the host [`CounterfactualInterventionAuthorityV1`];
//! 4. the EPF1 execution-profile and TPS1 trust-policy identities bound by
//!    the plan against the host-admitted records;
//! 5. the admission preflight against the host's
//!    [`CounterfactualHostPreflightV1`], in this order: the Scenario Room
//!    identity and digest ([`CounterfactualAdmissionErrorV1::RoomMismatch`]),
//!    the Plugin composition digest
//!    ([`CounterfactualAdmissionErrorV1::PluginCompositionMismatch`]), every
//!    frozen `ExogenousFrozen` then `FixedPolicy` descriptor, in plan order,
//!    through the host [`CounterfactualFrozenArtifactsV1`] port
//!    ([`CounterfactualAdmissionErrorV1::FrozenArtifactMissing`] or
//!    [`CounterfactualAdmissionErrorV1::FrozenArtifactDigestMismatch`]), and
//!    the requested `ReplayClaim` against the host's evaluated claim
//!    ([`CounterfactualAdmissionErrorV1::ReplayClaimInsufficient`]);
//! 6. the Fork: its persisted counterfactual basis (committed Logical Head,
//!    generation, and published facts, read at one consistent point) and its
//!    recorded parent cut against the CFP1 parent Timeline and cut `Seq`;
//! 7. the expected plan digest and trust, revocation, and erasure epochs
//!    against the persisted basis, so a stale plan or epoch fails fast before
//!    the host derives a frontier;
//! 8. the closed dependency graph and the derived `RCF1` frontier, supplied
//!    by the host [`CounterfactualFrontierSourceV1`] and re-validated here;
//! 9. the frontier's dependency-graph digest against the persisted basis;
//! 10. the `SIV1` invalidation built here, with its invalid-artifact index and
//!     cache/checkpoint eviction set;
//! 11. the value bytes of every Intervention the first Tick delivers: each one
//!     effective at that Tick that matches a target the stager declares is read
//!     through the host [`CounterfactualInterventionValueReadPortV1`] and
//!     checked by [`DeliveredInterventionV1::checked`]
//!     ([`CounterfactualAdmissionErrorV1::InterventionValueRejected`], or
//!     [`CounterfactualAdmissionErrorV1::Store`] for a failed read). No other
//!     value is read, and there is no delivery without its bytes;
//! 12. the first recomputation Tick and its dependencies, staged by the
//!     [`CounterfactualDeclaringTickStagerV1`] from staged inputs only and
//!     validated here as the Tick's [`TickDependencyRecordV1`]. A stager
//!     declares the Tick either as records or as Driver steps (see
//!     [`CounterfactualStagedTickV1`]); this seam resolves the steps against
//!     the Fork's inherited prefix and the Ticks its generation already
//!     recorded, and assembles their record, all before any store call. The
//!     digest of the stager's declared Intervention targets and per-Driver
//!     observation (verified-prefix flag and Event subscriptions) is read
//!     before the Tick is staged, and the receipt binds it. The stager also
//!     receives the Fork head it observes and the generation's provisional
//!     window, both empty for the admitted Tick: the window is the committed
//!     Events of the generation's earlier Ticks as stored, and a staged draft
//!     whose `causation_id` names one of them is refused.
//!
//! Only then does it make exactly one
//! [`CounterfactualDependencyRecordingPortV1::commit_counterfactual_invalidation_with_dependencies`]
//! call, or on a classified Fork one
//! [`ClassifiedCounterfactualStorePortV1::commit_classified_counterfactual_invalidation`]
//! call, which records the dependency record atomically with the Tick's
//! Events.
//! The store rechecks the Fork head, plan digest, dependency-graph digest,
//! prior generation, and trust, revocation, and erasure epochs inside its
//! transaction; a mismatch returns
//! [`CounterfactualAdmissionErrorV1::InvalidationConflict`] and commits
//! nothing. Every earlier rejection commits nothing because the only write is
//! that one call. Success commits `RCF1`, `SIV1`, exactly one generation
//! increment, the index, the eviction set, and the first recomputation Tick
//! as one transaction, so readers never observe mixed generations.
//!
//! # Unknown commit outcome
//!
//! When the commit call reports `OutcomeUnknown` the transaction may or may
//! not have landed, so the coordinator never reports that nothing committed.
//! It runs the port's recovery read,
//! [`CounterfactualStorePortV1::committed_generation_receipt`] at the
//! command's new generation: this command's receipt is returned as if the
//! commit had reported it; another invalidation's receipt is
//! `InvalidationConflict(PriorGeneration)`; no receipt means nothing
//! committed and is `Store(StorageFailure)`, after which `admit` may be
//! retried. When the recovery read itself fails the outcome stays unknown:
//! [`CounterfactualAdmissionErrorV1::CommitOutcomeUnknown`] carries the
//! [`CounterfactualPendingCommitV1`] to re-read with
//! [`CounterfactualCoordinatorV1::resolve_pending_commit`]; `admit` must not
//! be retried blindly.
//!
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use pos_conformance::counterfactual::frontier_artifacts::{
    FrontierArtifactErrorV1, UnknownEdgeCoordinateV1,
};
use pos_conformance::counterfactual::plan::{
    CounterfactualPlanContractErrorV1, CounterfactualPlanV1, FrozenArtifactDescriptorV1,
    PlanExecutionProfileRefV1, PlanTrustPolicyRefV1,
};
use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_conformance::{
    DependencyClassV1, DependencyNodeV1, ExecutionProfileV1, InvalidArtifactV1,
    RecomputationFrontierV1, ReplayClaimV1, SuffixInvalidationReasonV1, SuffixInvalidationV1,
    TrustPolicySnapshotV1, UnknownEdgePolicyV1,
};
use pos_core::output_policy::OutputAuthorityV1;
use pos_core::{
    assemble_provisional_tick, CoreError, CounterfactualBasisV1, CounterfactualDependencyErrorV1,
    CounterfactualDependencyRecordingPortV1, CounterfactualFactsV1,
    CounterfactualGenerationReceiptV1, CounterfactualInvalidationCommandV1,
    CounterfactualInvalidationInputV1, CounterfactualInvalidationOutcomeV1,
    CounterfactualStoreErrorV1, CounterfactualStorePortV1, CounterfactualTickOutcomeV1,
    DependencyEdgeRecordV1, DependencyNodeRecordV1, Event, EventDraft, EventId, FactualCutV1,
    FactualDependencyErrorV1, FactualOwnerIdV1, FactualPrefixReadPortV1, FactualPriorNodeV1,
    ForkGenerationV1, Hash, InvalidationConflictV1, PipelineContractErrorV1, PipelineDraftBatchV1,
    ProvisionalDriverStepV1, ProvisionalInputV1, ProvisionalOutputV1,
    ProvisionalRootAuthorizationV1, ProvisionalTickContextV1, ProvisionalTickShapeV1,
    RecomputationFrontierBytesV1, RecordedNodeOriginV1, ReplayClaimEvaluationV1, Seq,
    SuffixInvalidationBytesV1, TickDependencyRecordV1, TimelineId, MAX_FORK_EVENT_TYPE_BYTES_V1,
    MAX_OUTPUT_DIRECT_INPUTS_V1, MAX_STEP_INPUTS_PER_DRIVER_V1,
};
use pos_store::{
    ClassifiedCounterfactualErrorV1, ClassifiedCounterfactualStorePortV1,
    ClassifiedProvenanceErrorV1, ClassifiedTickAuthorityV1,
};
use ulid::Ulid;

use crate::driver::{DeclaredOutputV1, DirectInputRefV1, InterventionTargetV1, StepOutput};

use super::carry::{PlanRootV1, ProvisionalCarryV1};
use super::declared_observation::{declared_observation_digest_v1, DeclaredObservationV1};
use super::host_ports::{CounterfactualEventReadPortV1, CounterfactualInterventionValueReadPortV1};
use super::request_plan::intervention_value_digest_of_bytes_v1;

/// The most bytes in one delivered Intervention value.
pub const MAX_INTERVENTION_VALUE_BYTES_V1: usize = 64 * 1024;

/// Why the value of an Intervention cannot be delivered to a Driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum InterventionValueRejectionV1 {
    /// The operation has no value bytes: it is not `AssignValue`.
    #[error("the Intervention operation has no value bytes")]
    UnsupportedOperation,
    /// The host holds no bytes for the value digest.
    #[error("the Intervention value is missing")]
    Missing,
    /// The bytes exceed [`MAX_INTERVENTION_VALUE_BYTES_V1`].
    #[error("the Intervention value is too large")]
    OutOfBounds,
    /// The bytes are not those of the Intervention's value digest.
    #[error("the Intervention value does not match its digest")]
    DigestMismatch,
}

/// One Intervention with the value bytes checked against its value digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveredInterventionV1<'a> {
    intervention: &'a InterventionV1,
    value: Arc<[u8]>,
}

impl<'a> DeliveredInterventionV1<'a> {
    /// Check `value` against `intervention`; this is the only constructor.
    ///
    /// # Errors
    /// Returns, in this order, `UnsupportedOperation` for an operation other
    /// than `AssignValue`, `OutOfBounds` for more than
    /// [`MAX_INTERVENTION_VALUE_BYTES_V1`] bytes, and `DigestMismatch` when
    /// the value digest of `value` is not the Intervention's.
    pub fn checked(
        intervention: &'a InterventionV1,
        value: Arc<[u8]>,
    ) -> Result<Self, InterventionValueRejectionV1> {
        if intervention.operation != InterventionOperationV1::AssignValue {
            Err(InterventionValueRejectionV1::UnsupportedOperation)
        } else if value.len() > MAX_INTERVENTION_VALUE_BYTES_V1 {
            Err(InterventionValueRejectionV1::OutOfBounds)
        } else if intervention_value_digest_of_bytes_v1(&value) != intervention.value_digest {
            Err(InterventionValueRejectionV1::DigestMismatch)
        } else {
            Ok(Self {
                intervention,
                value,
            })
        }
    }

    /// Borrow the Intervention.
    #[must_use]
    pub const fn intervention(&self) -> &'a InterventionV1 {
        self.intervention
    }

    /// Borrow the checked value bytes.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Share the checked value bytes without copying them.
    pub(crate) fn shared_value(&self) -> Arc<[u8]> {
        Arc::clone(&self.value)
    }
}

/// `SIV1` artifact class of every invalidated endogenous output.
pub const ENDOGENOUS_ARTIFACT_CLASS_V1: &str = "EndogenousRecomputed";

pub use super::COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1;

/// Closed safe errors of counterfactual admission.
///
/// Errors carry only closed codes, the first canonical edge coordinate, or a
/// store conflict; no subject data is exposed.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CounterfactualAdmissionErrorV1 {
    /// The CFP1 plan is invalid.
    #[error("counterfactual plan is invalid")]
    Plan(#[source] CounterfactualPlanContractErrorV1),
    /// The Principal or capability of an Intervention is not authorized.
    #[error("counterfactual Intervention is not authorized")]
    UnauthorizedIntervention,
    /// The consent decision of an Intervention is invalid.
    #[error("counterfactual Intervention consent is invalid")]
    ConsentInvalid,
    /// An Intervention targets state that cannot be intervened on.
    #[error("counterfactual Intervention target is not intervenable")]
    TargetNotIntervenable,
    /// The host EPF1 profile is invalid or is not the plan's profile.
    #[error("counterfactual execution profile is incompatible")]
    IncompatibleExecutionProfile,
    /// The host TPS1 snapshot is invalid or is not the plan's snapshot.
    #[error("counterfactual trust policy does not match the plan")]
    TrustPolicyMismatch,
    /// The plan's Scenario Room identity or digest is not the host's.
    #[error("counterfactual room does not match the plan")]
    RoomMismatch,
    /// The plan's Plugin composition digest is not the host's.
    #[error("counterfactual Plugin composition does not match the plan")]
    PluginCompositionMismatch,
    /// A frozen artifact the plan reuses is not available.
    #[error("counterfactual frozen artifact is missing")]
    FrozenArtifactMissing,
    /// A frozen artifact is available but its digest is not the plan's.
    #[error("counterfactual frozen artifact digest does not match")]
    FrozenArtifactDigestMismatch,
    /// The plan requests a stronger `ReplayClaim` than the host supports.
    #[error("counterfactual replay claim is insufficient")]
    ReplayClaimInsufficient,
    /// The Fork's recorded parent cut is absent or is not the plan's.
    #[error("counterfactual parent cut was not found")]
    ParentCutNotFound,
    /// The parent is bound to a community profile, so no counterfactual work
    /// is served from a cut of it.
    #[error("counterfactual work is unavailable on the parent Timeline")]
    ParentUnavailable,
    /// A required direct dependency edge is missing under `Reject`.
    #[error("counterfactual dependency graph is incomplete")]
    DependencyGraphIncomplete(UnknownEdgeCoordinateV1),
    /// A dependency edge is undeclared or names an undeclared node.
    #[error("counterfactual dependency edge is unknown")]
    UnknownDependencyEdge(UnknownEdgeCoordinateV1),
    /// The dependency graph or its frontier derivation is otherwise invalid.
    #[error("counterfactual dependency graph is invalid")]
    DependencyGraphInvalid,
    /// The derived frontier violates the standalone `RCF1` contract.
    #[error("counterfactual frontier violates the RCF1 contract")]
    Frontier(#[source] FrontierArtifactErrorV1),
    /// The derived frontier does not bind the plan and request, or a staged
    /// steps-form Tick records an Intervention that none of its nodes consumes.
    #[error("counterfactual frontier does not bind the plan")]
    FrontierBindingMismatch,
    /// The global frontier lies before the first Tick or after the earliest
    /// Intervention.
    #[error("counterfactual frontier is out of range")]
    FrontierOutOfRange,
    /// The built invalidation violates the standalone `SIV1` contract.
    #[error("counterfactual invalidation violates the SIV1 contract")]
    Invalidation(#[source] FrontierArtifactErrorV1),
    /// The value of an Intervention the first Tick delivers was rejected;
    /// nothing was staged or committed.
    #[error("counterfactual Intervention value is rejected")]
    InterventionValueRejected(#[source] InterventionValueRejectionV1),
    /// The stager failed to stage the first recomputation Tick.
    #[error("counterfactual first Tick staging failed")]
    PluginFailure,
    /// The staged first-Tick drafts are empty, malformed, or oversized, or a
    /// draft's Event type exceeds [`MAX_FORK_EVENT_TYPE_BYTES_V1`]
    /// (`FieldOutOfBounds`).
    #[error("counterfactual staged first Tick is invalid")]
    StagedTickRejected(#[source] PipelineContractErrorV1),
    /// A staged draft uses the coordinator-reserved checkpoint Event type.
    #[error("counterfactual staged Tick uses a reserved Event type")]
    ReservedEventType,
    /// The staged dependency declaration is not a valid provisional record
    /// of the Tick ([`TickDependencyRecordV1::try_new`]), or a declared node
    /// lies at or before the previous recorded Tick, the parent cut for the
    /// first Tick (`BindingMismatch`).
    #[error("counterfactual staged dependency declaration is invalid")]
    DependencyDeclarationRejected(#[source] CounterfactualDependencyErrorV1),
    /// A Driver's declared step input does not resolve against the Fork's
    /// inherited prefix, breaks a classification rule, or the Fork's recorded
    /// set cannot take another Tick.
    #[error("counterfactual driver declaration is rejected")]
    DriverDeclarationRejected(#[source] FactualDependencyErrorV1),
    /// A persisted fact changed before commit; nothing was committed.
    #[error("counterfactual invalidation conflicts with committed state")]
    InvalidationConflict(InvalidationConflictV1),
    /// The counterfactual store rejected or failed the operation.
    #[error("counterfactual store operation failed")]
    Store(#[source] CounterfactualStoreErrorV1),
    /// The host's resolver or the store rejected the provenance of a
    /// classified commit; nothing was committed.
    #[error("counterfactual classified provenance was rejected")]
    ClassifiedProvenance(#[source] ClassifiedProvenanceErrorV1),
    /// The commit may or may not have landed and the recovery read failed.
    /// Re-read with [`CounterfactualCoordinatorV1::resolve_pending_commit`];
    /// do not retry the admission blindly.
    #[error("counterfactual commit outcome is unknown")]
    CommitOutcomeUnknown(CounterfactualPendingCommitV1),
}

/// One classified commit's outcome as an admission error: a storage error
/// keeps its store mapping, and a provenance rejection is
/// [`CounterfactualAdmissionErrorV1::ClassifiedProvenance`].
impl From<ClassifiedCounterfactualErrorV1> for CounterfactualAdmissionErrorV1 {
    fn from(error: ClassifiedCounterfactualErrorV1) -> Self {
        match error {
            ClassifiedCounterfactualErrorV1::Store(store) => Self::Store(store),
            ClassifiedCounterfactualErrorV1::Provenance(provenance) => {
                Self::ClassifiedProvenance(provenance)
            }
        }
    }
}

/// The coordinate of an invalidation whose commit outcome is unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CounterfactualPendingCommitV1 {
    /// The Fork generation the invalidation would have committed.
    pub generation: ForkGenerationV1,
    /// The `SIV1` digest of the invalidation.
    pub invalidation_digest: Hash,
}

/// Host-declared append authority of the Fork being admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CounterfactualForkAppendAuthorityV1 {
    /// An ordinary Fork whose Events are appended through the generic path.
    Generic,
    /// A host-classified Fork: appends go through the classified
    /// counterfactual commit with resolver-supplied authority.
    ClassifiedAdmission,
}

/// Host port that lends the classified append authority of one transaction.
///
/// The coordinator calls it once per classified commit, right before the
/// store call, and drops the authority after that call. The store, not the
/// borrow, decides at commit time whether the session and permit are live.
pub trait CounterfactualClassifiedSourceResolverV1 {
    /// Lend the live session and the one host-internal append permit for a
    /// commit on `fork` in `generation`.
    ///
    /// # Errors
    /// Returns `Unauthenticated` when no live session or permit is available
    /// for the Fork, and `InvalidRequest` when the Fork is not one this
    /// resolver serves.
    fn authority_for(
        &mut self,
        fork: TimelineId,
        generation: ForkGenerationV1,
    ) -> Result<ClassifiedTickAuthorityV1<'_>, ClassifiedProvenanceErrorV1>;
}

/// The resolver of a host that serves Generic Forks only.
///
/// It holds no session: a Generic Fork never calls the resolver, and a
/// classified commit through it is `Unauthenticated`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GenericForksOnlyV1;

impl CounterfactualClassifiedSourceResolverV1 for GenericForksOnlyV1 {
    fn authority_for(
        &mut self,
        _fork: TimelineId,
        _generation: ForkGenerationV1,
    ) -> Result<ClassifiedTickAuthorityV1<'_>, ClassifiedProvenanceErrorV1> {
        Err(ClassifiedProvenanceErrorV1::Unauthenticated)
    }
}

/// The host's authority and consent decision for one Intervention.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterventionDecisionV1 {
    /// The Principal, capability, and consent decision are valid.
    Authorized,
    /// The Principal or capability is not authorized.
    Unauthorized,
    /// The consent decision or consent epoch is invalid.
    ConsentInvalid,
    /// The target is consent, capability, trust, erasure, Timeline identity,
    /// audit integrity, or otherwise not intervenable.
    TargetNotIntervenable,
}

/// Host authority that decides every Intervention of a plan.
pub trait CounterfactualInterventionAuthorityV1 {
    /// Decide whether `intervention` may be admitted.
    fn decide(&self, intervention: &InterventionV1) -> InterventionDecisionV1;
}

/// One provisional output of the prior Fork generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CounterfactualProvisionalOutputV1 {
    /// Exact producer node coordinate of the output.
    pub node: DependencyNodeV1,
    /// Closed class assigned to the output.
    pub class: DependencyClassV1,
}

/// The graph-derived frontier and the prior generation's provisional outputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CounterfactualFrontierDerivationV1 {
    /// Sealed `RCF1` frontier derived from the validated dependency graph.
    pub frontier: RecomputationFrontierV1,
    /// Every provisional output of the prior generation, in any order.
    pub provisional_outputs: Vec<CounterfactualProvisionalOutputV1>,
}

/// Host port that validates the closed dependency graph and derives `RCF1`.
pub trait CounterfactualFrontierSourceV1 {
    /// Validate the Fork's closed dependency graph for `plan` and derive its
    /// sealed `RCF1` frontier with `frontier_id` and `provenance_digest`.
    ///
    /// # Errors
    /// Returns `DependencyGraphIncomplete`, `UnknownDependencyEdge`, or
    /// `DependencyGraphInvalid` for a rejected graph or derivation.
    fn derive_frontier(
        &mut self,
        plan: &CounterfactualPlanV1,
        frontier_id: [u8; 16],
        provenance_digest: [u8; 32],
    ) -> Result<CounterfactualFrontierDerivationV1, CounterfactualAdmissionErrorV1>;
}

/// Opaque failure of a stager; it carries no Plugin data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CounterfactualTickFailureV1;

/// The staged, immutable inputs one recomputation Tick may read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CounterfactualTickInputsV1<'a> {
    generation: ForkGenerationV1,
    tick: u64,
    interventions: &'a [InterventionV1],
    delivered: &'a [DeliveredInterventionV1<'a>],
    exogenous_descriptors: &'a [FrozenArtifactDescriptorV1],
    fixed_policy_descriptors: &'a [FrozenArtifactDescriptorV1],
    observed_through: Seq,
    provisional_events: &'a [Event],
}

impl<'a> CounterfactualTickInputsV1<'a> {
    /// Return the new Fork generation the Tick is staged under.
    #[must_use]
    pub const fn generation(&self) -> ForkGenerationV1 {
        self.generation
    }

    /// Return the recomputation Tick number.
    #[must_use]
    pub const fn tick(&self) -> u64 {
        self.tick
    }

    /// Borrow the ordered Interventions effective at or before this Tick.
    #[must_use]
    pub const fn effective_interventions(&self) -> &'a [InterventionV1] {
        self.interventions
    }

    /// Borrow the effective Interventions that match a target the stager
    /// declares, in plan order, each with its checked value bytes.
    #[must_use]
    pub const fn delivered_interventions(&self) -> &'a [DeliveredInterventionV1<'a>] {
        self.delivered
    }

    /// Borrow the plan's `ExogenousFrozen` descriptors.
    #[must_use]
    pub const fn exogenous_descriptors(&self) -> &'a [FrozenArtifactDescriptorV1] {
        self.exogenous_descriptors
    }

    /// Borrow the plan's `FixedPolicy` descriptors.
    #[must_use]
    pub const fn fixed_policy_descriptors(&self) -> &'a [FrozenArtifactDescriptorV1] {
        self.fixed_policy_descriptors
    }

    /// Return the Fork head the Tick observes: the head after the previous
    /// committed Tick of the generation, or the parent cut for the admitted
    /// Tick.
    #[must_use]
    pub const fn observed_through(&self) -> Seq {
        self.observed_through
    }

    /// Borrow the provisional window: the retained committed Events of the
    /// generation's earlier Ticks, as stored, in `Seq` order.
    #[must_use]
    pub const fn provisional_events(&self) -> &'a [Event] {
        self.provisional_events
    }

    /// Build the inputs of one Tick.
    #[must_use]
    pub const fn new(
        generation: ForkGenerationV1,
        tick: u64,
        interventions: &'a [InterventionV1],
        delivered: &'a [DeliveredInterventionV1<'a>],
        exogenous_descriptors: &'a [FrozenArtifactDescriptorV1],
        fixed_policy_descriptors: &'a [FrozenArtifactDescriptorV1],
        observed_through: Seq,
        provisional_events: &'a [Event],
    ) -> Self {
        Self {
            generation,
            tick,
            interventions,
            delivered,
            exogenous_descriptors,
            fixed_policy_descriptors,
            observed_through,
            provisional_events,
        }
    }
}

/// One Driver's declared step of a provisional Tick.
///
/// It is the Driver's own [`StepOutput`] with the Driver's owner ID, scheduler
/// position and replay identity, and the replay obligation of each output, so
/// the seam can record the Driver's step and output nodes without the stager
/// holding a store.
///
/// The steps form records only the Interventions of the plan as root nodes.
/// An `ExogenousFrozen` or `FixedPolicy` descriptor has no effective Tick, so
/// a Tick that must record one is declared in the records form.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CounterfactualDeclaredStepV1 {
    /// The Driver's owner ID.
    pub owner: FactualOwnerIdV1,
    /// The Driver's scheduler position, at least one.
    pub scheduler_position: u32,
    /// The Driver's replay identity, which its step node binds.
    pub policy_identity: Hash,
    /// The drafts and declared inputs of the Driver's step.
    pub output: StepOutput,
    /// The replay obligation of each output, in output order; one per output.
    pub output_authorities: Vec<OutputAuthorityV1>,
}

/// One recomputation Tick's Event drafts with its declared dependencies.
///
/// A staged Tick is in exactly one of two forms. The records form leaves
/// `steps` empty: the host supplies the declaration, and the shared staging
/// seam validates it as the provisional [`TickDependencyRecordV1`] for the
/// staged Tick, with the nodes strictly ascending by position key and the
/// edges in canonical `IDP1` order, as [`TickDependencyRecordV1::try_new`]
/// requires. The steps form fills `steps` and leaves `drafts`, `nodes` and
/// `edges` empty: the drafts are those of every step's outputs in step order
/// then output order, the steps are strictly ascending by scheduler position
/// then owner with a scheduler position of at least one, and the seam resolves
/// every declared input against the Fork's inherited prefix and the Ticks its
/// generation already recorded, and assembles the record. Any mix of the two
/// forms, and a step with other than one authority per output, is
/// [`CounterfactualAdmissionErrorV1::DependencyDeclarationRejected`] with
/// `BindingMismatch`; a step at position zero is `FieldOutOfBounds`, steps
/// out of order are `NonCanonicalOrder` and a repeated step is
/// `DuplicateIdentity`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CounterfactualStagedTickV1 {
    /// The ordered Event drafts of the Tick (records form).
    pub drafts: Vec<EventDraft>,
    /// The declared provisional nodes of the Tick (records form).
    pub nodes: Vec<DependencyNodeRecordV1>,
    /// The declared edges whose consumers are nodes of the Tick (records form).
    pub edges: Vec<DependencyEdgeRecordV1>,
    /// The declared Driver steps of the Tick (steps form).
    pub steps: Vec<CounterfactualDeclaredStepV1>,
}

impl CounterfactualStagedTickV1 {
    /// Whether the Tick fills both the records form and the steps form.
    const fn mixes_forms(&self) -> bool {
        let records = !self.drafts.is_empty() || !self.nodes.is_empty() || !self.edges.is_empty();
        records && !self.steps.is_empty()
    }
}

/// Driver/Plugin stage that produces one recomputation Tick's Event drafts
/// together with its declared dependencies.
///
/// It stages every recomputation Tick of
/// [`CounterfactualCoordinatorV1::admit`] and the suffix slice's
/// `recompute_suffix`, and it is the only producer of a Tick's declaration. A
/// Driver or Plugin declares through the steps form of
/// [`CounterfactualStagedTickV1`]; the stager never receives a store.
///
/// A stager returns the same declared targets and Driver observations for its
/// whole life.
pub trait CounterfactualDeclaringTickStagerV1 {
    /// Stage the ordered Event drafts and the declared dependencies of one
    /// Tick from staged inputs only.
    ///
    /// # Errors
    /// Returns [`CounterfactualTickFailureV1`] when the Tick cannot be staged.
    fn stage_tick_with_dependencies(
        &mut self,
        inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1>;

    /// What this stager's Drivers are declared to observe.
    ///
    /// It lists the Intervention targets this stager delivers, in its
    /// declaration order, and each Driver's verified-prefix flag and Event
    /// subscriptions, one entry per Driver in registration order.
    fn declared_observation(&self) -> DeclaredObservationV1;
}

/// The digest of a stager's declared `observation`.
pub(super) fn observation_digest(observation: &DeclaredObservationV1) -> Hash {
    declared_observation_digest_v1(
        &observation.intervention_targets,
        &observation.driver_observations,
    )
}

/// Availability of one frozen artifact with the plan's exact digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrozenArtifactAvailabilityV1 {
    /// The artifact is available with exactly the descriptor's digest.
    Present,
    /// The artifact is not available.
    Missing,
    /// An artifact is available but its digest differs from the descriptor's.
    DigestMismatch,
}

/// Host port that reports the availability of the plan's frozen artifacts.
pub trait CounterfactualFrozenArtifactsV1 {
    /// Report whether the artifact `descriptor` names is available with
    /// exactly `descriptor.artifact_digest`.
    fn availability(&self, descriptor: &FrozenArtifactDescriptorV1)
        -> FrozenArtifactAvailabilityV1;
}

/// The host state the admission preflight compares the plan with.
///
/// `room_id` and `room_digest` mirror the plan's room identity pair on
/// purpose, so a host cannot supply a digest without naming the room.
#[derive(Clone, Copy)]
pub struct CounterfactualHostPreflightV1<'a> {
    /// Expected Scenario Room identifier.
    pub room_id: &'a str,
    /// Expected digest of the Scenario Room closure.
    pub room_digest: [u8; 32],
    /// Expected digest of the pinned Plugin composition.
    pub plugin_composition_digest: [u8; 32],
    /// Availability of the plan's frozen artifacts.
    pub frozen_artifacts: &'a dyn CounterfactualFrozenArtifactsV1,
    /// The host's evaluated `ReplayClaim`; the plan may not request a
    /// stronger one.
    pub replay_claim: &'a ReplayClaimEvaluationV1,
}

/// One counterfactual admission request.
#[derive(Clone, Copy)]
pub struct CounterfactualAdmissionRequestV1<'a> {
    /// CFP1 plan to admit.
    pub plan: &'a CounterfactualPlanV1,
    /// Fork Timeline whose suffix is invalidated.
    pub fork: TimelineId,
    /// Host-declared append authority of the Fork.
    pub fork_append_authority: CounterfactualForkAppendAuthorityV1,
    /// Host-admitted EPF1 execution profile.
    pub execution_profile: &'a ExecutionProfileV1,
    /// Host-admitted TPS1 trust-policy snapshot.
    pub trust_policy: &'a TrustPolicySnapshotV1,
    /// Host state for the room, composition, artifact, and claim preflight.
    pub preflight: CounterfactualHostPreflightV1<'a>,
    /// Current authority revocation epoch.
    pub revocation_epoch: u64,
    /// Current erasure epoch.
    pub erasure_epoch: u64,
    /// `RCF1` frontier ID.
    pub frontier_id: [u8; 16],
    /// `SIV1` invalidation ID.
    pub invalidation_id: [u8; 16],
    /// Provenance digest of the `RCF1` and `SIV1` records.
    pub provenance_digest: [u8; 32],
    /// Strictly ascending checkpoint digests of the prior generation.
    pub invalid_checkpoint_digests: &'a [[u8; 32]],
    /// Strictly ascending Projection/snapshot digests of the prior generation.
    pub invalid_projection_digests: &'a [[u8; 32]],
}

/// A failed store read; the store reports nothing more specific.
const STORAGE_FAILURE: CounterfactualAdmissionErrorV1 =
    CounterfactualAdmissionErrorV1::Store(CounterfactualStoreErrorV1::StorageFailure);

/// A commit whose outcome the store cannot report.
///
/// It is the one match target the admission commit and the suffix's Tick
/// append share for an unknown outcome.
pub(super) const COMMIT_OUTCOME_UNKNOWN: ClassifiedCounterfactualErrorV1 =
    ClassifiedCounterfactualErrorV1::Store(CounterfactualStoreErrorV1::OutcomeUnknown);

/// The core `CounterfactualCoordinator` admission slice.
///
/// It borrows the store that holds the counterfactual port for one command. In
/// a deployment that store is lent by the erasure host, which never hands its
/// adapter out.
pub struct CounterfactualCoordinatorV1<'s, S: ?Sized> {
    pub(super) store: &'s mut S,
}

/// The validated `SIV1` bytes with the index and eviction set derived from it.
struct InvalidationPartsV1 {
    bytes: Vec<u8>,
    invalid_artifacts: Vec<Hash>,
    evictions: Vec<Hash>,
}

impl<'s, S: ?Sized + CounterfactualEventReadPortV1 + CounterfactualStorePortV1>
    CounterfactualCoordinatorV1<'s, S>
{
    /// Borrow the store that holds the port for one command.
    #[must_use]
    pub const fn new(store: &'s mut S) -> Self {
        Self { store }
    }

    /// Borrow the store for generation-qualified reads.
    #[must_use]
    pub const fn store(&self) -> &S {
        self.store
    }

    /// Validate `request` and commit its invalidation, its first
    /// recomputation Tick, and that Tick's declared dependency record as one
    /// store transaction.
    ///
    /// See the module documentation for the validation order. The Tick is
    /// the first of a new generation, so a steps-form declaration resolves
    /// against the Fork's inherited prefix alone: its carry starts empty.
    ///
    /// # Errors
    /// Returns the first closed safe error, including
    /// [`CounterfactualAdmissionErrorV1::DependencyDeclarationRejected`] for
    /// a declaration the seam rejects before any store call,
    /// [`CounterfactualAdmissionErrorV1::DriverDeclarationRejected`] for a
    /// declared step input it cannot resolve, and, under the `Reject` policy,
    /// [`CounterfactualAdmissionErrorV1::DependencyGraphIncomplete`] for a
    /// step node that declares no input. The Fork's cut
    /// must not be mid-Tick and `plan.parent_cut_tick` must equal the cut
    /// Tick of the parent's recorded prefix, otherwise
    /// [`CounterfactualAdmissionErrorV1::ParentCutNotFound`]; a parent bound
    /// to a community profile is
    /// [`CounterfactualAdmissionErrorV1::ParentUnavailable`], and any other
    /// failed prefix read [`CounterfactualAdmissionErrorV1::Store`]. The store's
    /// `BindingMismatch` for a record it rejects is
    /// [`CounterfactualAdmissionErrorV1::Store`]. Every error except
    /// [`CounterfactualAdmissionErrorV1::CommitOutcomeUnknown`] commits
    /// nothing, the record included; that one means the commit may have
    /// landed: re-read it with [`Self::resolve_pending_commit`] and never
    /// retry blindly. On a classified Fork, a `resolver` failure or a
    /// provenance rejection by the store is
    /// [`CounterfactualAdmissionErrorV1::ClassifiedProvenance`]; a Generic
    /// Fork never calls `resolver`.
    pub fn admit(
        &mut self,
        request: &CounterfactualAdmissionRequestV1<'_>,
        authority: &impl CounterfactualInterventionAuthorityV1,
        frontier_source: &mut impl CounterfactualFrontierSourceV1,
        stager: &mut impl CounterfactualDeclaringTickStagerV1,
        values: &dyn CounterfactualInterventionValueReadPortV1,
        resolver: &mut impl CounterfactualClassifiedSourceResolverV1,
    ) -> Result<CounterfactualGenerationReceiptV1, CounterfactualAdmissionErrorV1>
    where
        S: ClassifiedCounterfactualStorePortV1 + FactualPrefixReadPortV1,
    {
        self.admit_dispatch(
            request,
            authority,
            frontier_source,
            (stager, values),
            resolver,
        )
    }

    /// Select the seam the Fork's declared append authority commits through,
    /// and run the one admission body with it.
    fn admit_dispatch(
        &mut self,
        request: &CounterfactualAdmissionRequestV1<'_>,
        authority: &impl CounterfactualInterventionAuthorityV1,
        frontier_source: &mut impl CounterfactualFrontierSourceV1,
        (stager, values): (
            &mut impl CounterfactualDeclaringTickStagerV1,
            &dyn CounterfactualInterventionValueReadPortV1,
        ),
        resolver: &mut impl CounterfactualClassifiedSourceResolverV1,
    ) -> Result<CounterfactualGenerationReceiptV1, CounterfactualAdmissionErrorV1>
    where
        S: ClassifiedCounterfactualStorePortV1 + FactualPrefixReadPortV1,
    {
        let observation = observation_digest(&stager.declared_observation());
        match request.fork_append_authority {
            CounterfactualForkAppendAuthorityV1::Generic => self.admit_through(
                request,
                authority,
                frontier_source,
                (&mut RecordingSeamV1(stager), values),
                observation,
            ),
            CounterfactualForkAppendAuthorityV1::ClassifiedAdmission => self.admit_through(
                request,
                authority,
                frontier_source,
                (
                    &mut ClassifiedSeamV1::new(stager, resolver, request.plan),
                    values,
                ),
                observation,
            ),
        }
    }

    /// The one admission body: validate `request`, stage the first Tick
    /// through `seam`, and commit through it.
    fn admit_through<M: TickSeamV1<S>>(
        &mut self,
        request: &CounterfactualAdmissionRequestV1<'_>,
        authority: &impl CounterfactualInterventionAuthorityV1,
        frontier_source: &mut impl CounterfactualFrontierSourceV1,
        (seam, values): (&mut M, &dyn CounterfactualInterventionValueReadPortV1),
        observation: Hash,
    ) -> Result<CounterfactualGenerationReceiptV1, CounterfactualAdmissionErrorV1> {
        let plan = request.plan;
        plan.validate()
            .map_err(CounterfactualAdmissionErrorV1::Plan)?;
        authorize(plan, authority)?;
        check_host_state(request)?;
        let basis = self.checked_basis::<M>(request)?;
        check_persisted_facts(request, &basis)?;
        let derivation = frontier_source.derive_frontier(
            plan,
            request.frontier_id,
            request.provenance_digest,
        )?;
        let frontier = frontier_cbor(request, &derivation)?;
        check_graph_digest(&basis, &derivation.frontier)?;
        let invalidation = invalidation_parts(request, &basis, &derivation)?;
        let tick = derivation.frontier.global_frontier_tick;
        let generation = ForkGenerationV1 {
            fork: request.fork,
            generation: next_generation(&basis),
        };
        let (drafts, record) = seam.stage(
            self.store,
            &TickStageV1 {
                plan,
                generation,
                tick,
                after_tick: plan.parent_cut_tick,
                carry: &ProvisionalCarryV1::new(&plan.interventions),
                observed_through: Seq::from_u64(plan.parent_cut_seq),
                window: &[],
                values,
            },
        )?;
        // Both records were validated above, so only the command's own
        // bindings can fail here; every store error maps once.
        let command = RecomputationFrontierBytesV1::try_from_canonical(frontier)
            .and_then(|frontier| {
                SuffixInvalidationBytesV1::try_from_canonical(invalidation.bytes).and_then(
                    |bytes| {
                        CounterfactualInvalidationCommandV1::try_new(
                            CounterfactualInvalidationInputV1 {
                                fork: request.fork,
                                fork_logical_head: basis.fork_logical_head,
                                trust_epoch: plan.trust_policy.epoch,
                                revocation_epoch: request.revocation_epoch,
                                erasure_epoch: request.erasure_epoch,
                                frontier,
                                invalidation: bytes,
                                invalid_artifacts: invalidation.invalid_artifacts,
                                evictions: invalidation.evictions,
                                first_tick: tick,
                                first_tick_drafts: drafts,
                                declared_observation_digest: observation,
                            },
                        )
                    },
                )
            })
            .map_err(CounterfactualAdmissionErrorV1::Store)?;
        self.commit(&command, &record, seam)
    }

    /// Read the Fork's persisted basis (fork point matches the plan), then
    /// run M's recorded parent cut check; nothing is derived or staged first.
    fn checked_basis<M: TickSeamV1<S>>(
        &self,
        request: &CounterfactualAdmissionRequestV1<'_>,
    ) -> Result<CounterfactualBasisV1, CounterfactualAdmissionErrorV1> {
        let basis = fork_basis(self.store, request)?;
        M::check_parent_cut(self.store, request.plan)?;
        Ok(basis)
    }

    /// Resolve an admission whose commit outcome was unknown by reading the
    /// receipt committed at its generation.
    ///
    /// # Errors
    /// Returns `InvalidationConflict(PriorGeneration)` when another
    /// invalidation committed that generation, `Store(StorageFailure)` when
    /// none did (nothing committed; the admission may be retried), and
    /// `CommitOutcomeUnknown` again when the read fails: read again, never
    /// retry the admission.
    pub fn resolve_pending_commit(
        &self,
        pending: CounterfactualPendingCommitV1,
    ) -> Result<CounterfactualGenerationReceiptV1, CounterfactualAdmissionErrorV1> {
        match self.store.committed_generation_receipt(pending.generation) {
            Ok(Some(receipt)) if receipt.invalidation_digest() == pending.invalidation_digest => {
                Ok(receipt)
            }
            Ok(Some(_)) => Err(CounterfactualAdmissionErrorV1::InvalidationConflict(
                InvalidationConflictV1::PriorGeneration,
            )),
            Ok(None) => Err(STORAGE_FAILURE),
            Err(_) => Err(CounterfactualAdmissionErrorV1::CommitOutcomeUnknown(
                pending,
            )),
        }
    }

    /// Make the one store call through the seam and map its outcome; an
    /// unknown outcome is resolved by the recovery read, never reported as
    /// nothing committed.
    fn commit<M: TickSeamV1<S>>(
        &mut self,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
        seam: &mut M,
    ) -> Result<CounterfactualGenerationReceiptV1, CounterfactualAdmissionErrorV1> {
        match seam.commit_invalidation(self.store, command, record) {
            Ok(CounterfactualInvalidationOutcomeV1::Committed(receipt)) => Ok(*receipt),
            Ok(CounterfactualInvalidationOutcomeV1::InvalidationConflict(conflict)) => Err(
                CounterfactualAdmissionErrorV1::InvalidationConflict(conflict),
            ),
            Err(COMMIT_OUTCOME_UNKNOWN) => {
                self.resolve_pending_commit(CounterfactualPendingCommitV1 {
                    generation: command.new_generation(),
                    invalidation_digest: command.invalidation().digest(),
                })
            }
            Err(error) => Err(error.into()),
        }
    }
}

/// Decide every Intervention in plan order and return the first denial.
fn authorize(
    plan: &CounterfactualPlanV1,
    authority: &impl CounterfactualInterventionAuthorityV1,
) -> Result<(), CounterfactualAdmissionErrorV1> {
    plan.interventions
        .iter()
        .try_for_each(|intervention| match authority.decide(intervention) {
            InterventionDecisionV1::Authorized => Ok(()),
            InterventionDecisionV1::Unauthorized => {
                Err(CounterfactualAdmissionErrorV1::UnauthorizedIntervention)
            }
            InterventionDecisionV1::ConsentInvalid => {
                Err(CounterfactualAdmissionErrorV1::ConsentInvalid)
            }
            InterventionDecisionV1::TargetNotIntervenable => {
                Err(CounterfactualAdmissionErrorV1::TargetNotIntervenable)
            }
        })
}

/// Check the host-supplied state in order: the EPF1/TPS1 profile, then the
/// preflight.
fn check_host_state(
    request: &CounterfactualAdmissionRequestV1<'_>,
) -> Result<(), CounterfactualAdmissionErrorV1> {
    check_profile(request).and_then(|()| check_preflight(request))
}

/// Prove the host EPF1 and TPS1 records are the ones the plan binds.
fn check_profile(
    request: &CounterfactualAdmissionRequestV1<'_>,
) -> Result<(), CounterfactualAdmissionErrorV1> {
    let plan = request.plan;
    let profile = PlanExecutionProfileRefV1::from_execution_profile_v1(request.execution_profile);
    if profile.as_ref().ok() != Some(&plan.execution_profile) {
        return Err(CounterfactualAdmissionErrorV1::IncompatibleExecutionProfile);
    }
    let trust = PlanTrustPolicyRefV1::from_trust_policy_snapshot_v1(request.trust_policy);
    if trust.as_ref().ok() != Some(&plan.trust_policy) {
        return Err(CounterfactualAdmissionErrorV1::TrustPolicyMismatch);
    }
    Ok(())
}

/// Prove the plan's room, Plugin composition, frozen artifacts, and requested
/// `ReplayClaim` are the host's; the first mismatch wins.
fn check_preflight(
    request: &CounterfactualAdmissionRequestV1<'_>,
) -> Result<(), CounterfactualAdmissionErrorV1> {
    let plan = request.plan;
    let host = &request.preflight;
    if (plan.room_id.as_str(), plan.room_digest) != (host.room_id, host.room_digest) {
        return Err(CounterfactualAdmissionErrorV1::RoomMismatch);
    }
    if plan.plugin_composition_digest != host.plugin_composition_digest {
        return Err(CounterfactualAdmissionErrorV1::PluginCompositionMismatch);
    }
    plan.exogenous_descriptors
        .iter()
        .chain(&plan.fixed_policy_descriptors)
        .try_for_each(|descriptor| check_artifact(host.frozen_artifacts, descriptor))?;
    // `Exact` only anchors the conversion of the host's evaluation into a
    // `ReplayClaimV1`: the result is the host's claim, never stronger than it.
    let evaluated = ReplayClaimV1::Exact.after_artifact_evaluation(host.replay_claim);
    if plan.replay_claim.is_no_stronger_than(evaluated) {
        Ok(())
    } else {
        Err(CounterfactualAdmissionErrorV1::ReplayClaimInsufficient)
    }
}

/// Map the host's availability answer for one frozen artifact to its error.
fn check_artifact(
    artifacts: &dyn CounterfactualFrozenArtifactsV1,
    descriptor: &FrozenArtifactDescriptorV1,
) -> Result<(), CounterfactualAdmissionErrorV1> {
    match artifacts.availability(descriptor) {
        FrozenArtifactAvailabilityV1::Present => Ok(()),
        FrozenArtifactAvailabilityV1::Missing => {
            Err(CounterfactualAdmissionErrorV1::FrozenArtifactMissing)
        }
        FrozenArtifactAvailabilityV1::DigestMismatch => {
            Err(CounterfactualAdmissionErrorV1::FrozenArtifactDigestMismatch)
        }
    }
}

/// Read the Fork's persisted basis and check its fork point against the plan.
fn fork_basis<S: ?Sized + CounterfactualEventReadPortV1 + CounterfactualStorePortV1>(
    store: &S,
    request: &CounterfactualAdmissionRequestV1<'_>,
) -> Result<CounterfactualBasisV1, CounterfactualAdmissionErrorV1> {
    let fork = request.fork;
    let basis = store
        .current_counterfactual_basis(fork)
        .map_err(CounterfactualAdmissionErrorV1::Store)?;
    let parent_cut = store
        .get_timeline(fork)
        .or(Err(STORAGE_FAILURE))?
        .and_then(|timeline| timeline.meta.fork_point)
        .map(|(parent, seq)| (parent.inner().to_bytes(), seq.as_u64()));
    if parent_cut == Some((request.plan.parent_timeline_id, request.plan.parent_cut_seq)) {
        Ok(basis)
    } else {
        Err(CounterfactualAdmissionErrorV1::ParentCutNotFound)
    }
}

/// The generation this admission commits. An exhausted generation wraps to
/// zero, which the `SIV1` validation rejects as `PriorGenerationMismatch`.
const fn next_generation(basis: &CounterfactualBasisV1) -> u64 {
    basis.generation.wrapping_add(1)
}

/// Fail fast, before the host derives a frontier, when the persisted plan
/// digest or an epoch already differs from this admission's; the store
/// rechecks them at commit. The dependency-graph digest is known only after
/// the derivation and is checked by [`check_graph_digest`].
fn check_persisted_facts(
    request: &CounterfactualAdmissionRequestV1<'_>,
    basis: &CounterfactualBasisV1,
) -> Result<(), CounterfactualAdmissionErrorV1> {
    let expected = CounterfactualBasisV1 {
        facts: CounterfactualFactsV1 {
            plan_digest: Hash::from_bytes(request.plan.plan_digest),
            trust_epoch: request.plan.trust_policy.epoch,
            revocation_epoch: request.revocation_epoch,
            erasure_epoch: request.erasure_epoch,
            ..basis.facts
        },
        ..*basis
    };
    expected.first_conflict(basis).map_or(Ok(()), |conflict| {
        Err(CounterfactualAdmissionErrorV1::InvalidationConflict(
            conflict,
        ))
    })
}

/// Fail fast, before staging, when the derived frontier's dependency-graph
/// digest is not the persisted one; the store rechecks it at commit.
fn check_graph_digest(
    basis: &CounterfactualBasisV1,
    frontier: &RecomputationFrontierV1,
) -> Result<(), CounterfactualAdmissionErrorV1> {
    if Hash::from_bytes(frontier.dependency_graph_digest) == basis.facts.dependency_graph_digest {
        Ok(())
    } else {
        Err(CounterfactualAdmissionErrorV1::InvalidationConflict(
            InvalidationConflictV1::DependencyGraphDigest,
        ))
    }
}

/// Re-validate the derived frontier, bind it, check its range, and return
/// its validated canonical bytes.
fn frontier_cbor(
    request: &CounterfactualAdmissionRequestV1<'_>,
    derivation: &CounterfactualFrontierDerivationV1,
) -> Result<Vec<u8>, CounterfactualAdmissionErrorV1> {
    let frontier = &derivation.frontier;
    let bytes = frontier
        .to_canonical_cbor()
        .map_err(CounterfactualAdmissionErrorV1::Frontier)?;
    check_frontier(request, frontier)?;
    check_provisional_outputs(derivation)?;
    Ok(bytes)
}

/// The global frontier `(tick, scheduler_position)` of `frontier`.
const fn global_frontier(frontier: &RecomputationFrontierV1) -> (u64, u32) {
    (
        frontier.global_frontier_tick,
        frontier.global_frontier_scheduler_position,
    )
}

/// Bind the frontier to the plan and request and check its global range.
fn check_frontier(
    request: &CounterfactualAdmissionRequestV1<'_>,
    frontier: &RecomputationFrontierV1,
) -> Result<(), CounterfactualAdmissionErrorV1> {
    let plan = request.plan;
    let bound = (
        frontier.frontier_id,
        frontier.plan_digest,
        frontier.parent_cut_digest,
        frontier.classification_bundle_digest,
        frontier.provenance_digest,
        frontier.endogenous_suffix_end_tick,
    );
    let expected = (
        request.frontier_id,
        plan.plan_digest,
        plan.parent_cut_digest,
        plan.classification_bundle_digest,
        request.provenance_digest,
        plan.horizon_tick,
    );
    if bound != expected || !seeds_are_the_interventions(plan, frontier) {
        return Err(CounterfactualAdmissionErrorV1::FrontierBindingMismatch);
    }
    let global = global_frontier(frontier);
    let in_range = match frontier.unknown_edge_policy {
        UnknownEdgePolicyV1::FullSuffixFromCut => global == (plan.first_tick, 0),
        UnknownEdgePolicyV1::Reject => plan.interventions.first().is_some_and(|earliest| {
            (plan.first_tick..=earliest.effective_tick).contains(&frontier.global_frontier_tick)
        }),
    };
    if in_range {
        Ok(())
    } else {
        Err(CounterfactualAdmissionErrorV1::FrontierOutOfRange)
    }
}

/// One seed or Intervention as compared: `(tick, schema, digest)`.
type SeedKey = (u64, u32, [u8; 32]);

/// Whether the `RCF1` seeds are exactly one affected node per plan
/// Intervention, each with that Intervention's INT1 digest, effective Tick,
/// and target schema.
///
/// Both sides are compared as sorted `(tick, schema, digest)` lists, so a
/// missing, extra, or repeated seed is a mismatch. The plan was validated, so
/// every INT1 digest exists; a failing one would only shorten the list.
fn seeds_are_the_interventions(
    plan: &CounterfactualPlanV1,
    frontier: &RecomputationFrontierV1,
) -> bool {
    let mut expected: Vec<SeedKey> = plan
        .interventions
        .iter()
        .filter_map(|intervention| {
            intervention.digest().ok().map(|digest| {
                (
                    intervention.effective_tick,
                    intervention.target_schema_id,
                    digest,
                )
            })
        })
        .collect();
    let mut seeds: Vec<SeedKey> = frontier
        .intervention_seed_nodes
        .iter()
        .map(|seed| (seed.tick, seed.schema_id, seed.artifact_digest))
        .collect();
    expected.sort_unstable();
    seeds.sort_unstable();
    // `RCF1` validation proved the affected nodes strictly ascending.
    expected == seeds
        && frontier
            .intervention_seed_nodes
            .iter()
            .all(|seed| frontier.affected_nodes.binary_search(seed).is_ok())
}

/// Reject a provisional output after the endogenous suffix end Tick: the
/// suffix runs from the global frontier through the horizon only.
fn check_provisional_outputs(
    derivation: &CounterfactualFrontierDerivationV1,
) -> Result<(), CounterfactualAdmissionErrorV1> {
    let end = derivation.frontier.endogenous_suffix_end_tick;
    if derivation
        .provisional_outputs
        .iter()
        .any(|output| output.node.tick > end)
    {
        Err(CounterfactualAdmissionErrorV1::FrontierOutOfRange)
    } else {
        Ok(())
    }
}

/// Build and seal `SIV1`, and derive its index and eviction set.
///
/// The invalid-artifact index holds the digest of every invalidated
/// artifact plus every `PresentationOnly` suffix output, deduplicated. It is
/// bounded by [`MAX_COUNTERFACTUAL_INVALID_ARTIFACTS_V1`] in
/// [`CounterfactualInvalidationCommandV1::try_new`]: a larger index is
/// rejected before any store write as
/// `Store(CounterfactualStoreErrorV1::FieldOutOfBounds)`, so the admission
/// fails closed and nothing is committed.
///
/// [`MAX_COUNTERFACTUAL_INVALID_ARTIFACTS_V1`]: pos_core::MAX_COUNTERFACTUAL_INVALID_ARTIFACTS_V1
fn invalidation_parts(
    request: &CounterfactualAdmissionRequestV1<'_>,
    basis: &CounterfactualBasisV1,
    derivation: &CounterfactualFrontierDerivationV1,
) -> Result<InvalidationPartsV1, CounterfactualAdmissionErrorV1> {
    let plan = request.plan;
    let frontier = &derivation.frontier;
    let fork_id = request.fork.inner().to_bytes();
    let reason = invalidation_reason(plan, frontier);
    let artifacts = invalid_artifacts(derivation, basis.generation, reason);
    let (invalid_start, invalid_end) = invalid_range(frontier, &artifacts)?;
    let index = digest_set(
        artifacts
            .iter()
            .map(|artifact| artifact.artifact_digest)
            .chain(
                suffix_outputs(derivation, DependencyClassV1::PresentationOnly)
                    .map(|node| node.artifact_digest),
            ),
    );
    let evictions = digest_set(
        request
            .invalid_checkpoint_digests
            .iter()
            .chain(request.invalid_projection_digests)
            .copied(),
    );
    let unsigned = SuffixInvalidationV1 {
        invalidation_id: request.invalidation_id,
        plan_digest: plan.plan_digest,
        fork_id,
        prior_generation: basis.generation,
        new_generation: next_generation(basis),
        frontier_digest: frontier.frontier_digest,
        invalid_start,
        invalid_end,
        invalid_artifacts: artifacts,
        invalid_checkpoint_digests: request.invalid_checkpoint_digests.to_vec(),
        invalid_projection_digests: request.invalid_projection_digests.to_vec(),
        retained_exogenous_digests: retained_descriptors(plan),
        reason,
        commit_timeline_id: fork_id,
        commit_seq: basis.fork_logical_head.as_u64(),
        commit_tick: frontier.global_frontier_tick,
        provenance_digest: request.provenance_digest,
        invalidation_digest: [0; 32],
    };
    seal_invalidation(unsigned).map(|bytes| InvalidationPartsV1 {
        bytes,
        invalid_artifacts: index,
        evictions,
    })
}

/// Fill the invalidation digest, then run the standalone `SIV1` validation.
///
/// This is the one place `SIV1` is sealed and encoded. The coordinator needs
/// the canonical bytes, and `SuffixInvalidationV1::seal` returns only the
/// sealed record, so sealing through it and then encoding would encode the
/// record once more than `digest` followed by `to_canonical_cbor`.
fn seal_invalidation(
    unsigned: SuffixInvalidationV1,
) -> Result<Vec<u8>, CounterfactualAdmissionErrorV1> {
    unsigned
        .digest()
        .and_then(|invalidation_digest| {
            SuffixInvalidationV1 {
                invalidation_digest,
                ..unsigned
            }
            .to_canonical_cbor()
        })
        .map_err(CounterfactualAdmissionErrorV1::Invalidation)
}

const fn invalidation_reason(
    plan: &CounterfactualPlanV1,
    frontier: &RecomputationFrontierV1,
) -> SuffixInvalidationReasonV1 {
    if matches!(
        frontier.unknown_edge_policy,
        UnknownEdgePolicyV1::FullSuffixFromCut
    ) {
        SuffixInvalidationReasonV1::UnknownEdgeFallback
    } else if plan.previous_plan_digest.is_some() {
        SuffixInvalidationReasonV1::ChangedIntervention
    } else {
        SuffixInvalidationReasonV1::NewIntervention
    }
}

/// The exact `SIV1` invalid range: the lowest and highest node of the
/// affected nodes and invalid-artifact producers, which must lie between the
/// global frontier and the endogenous suffix end Tick.
fn invalid_range(
    frontier: &RecomputationFrontierV1,
    artifacts: &[InvalidArtifactV1],
) -> Result<(DependencyNodeV1, DependencyNodeV1), CounterfactualAdmissionErrorV1> {
    let global = global_frontier(frontier);
    let nodes: BTreeSet<&DependencyNodeV1> = frontier
        .affected_nodes
        .iter()
        .chain(artifacts.iter().map(|artifact| &artifact.producer))
        .collect();
    match (nodes.first().copied(), nodes.last().copied()) {
        (Some(start), Some(end))
            if (start.tick, start.scheduler_position) >= global
                && end.tick <= frontier.endogenous_suffix_end_tick =>
        {
            Ok((start.clone(), end.clone()))
        }
        _ => Err(CounterfactualAdmissionErrorV1::FrontierOutOfRange),
    }
}

/// The producer of every provisional output of `class` at or after the
/// global frontier. Outputs after the endogenous suffix end Tick were
/// already rejected.
fn suffix_outputs(
    derivation: &CounterfactualFrontierDerivationV1,
    class: DependencyClassV1,
) -> impl Iterator<Item = &DependencyNodeV1> {
    let global = global_frontier(&derivation.frontier);
    derivation
        .provisional_outputs
        .iter()
        .filter(move |output| {
            output.class == class && (output.node.tick, output.node.scheduler_position) >= global
        })
        .map(|output| &output.node)
}

/// Every provisional endogenous output in the suffix, in canonical producer
/// order with duplicates merged.
fn invalid_artifacts(
    derivation: &CounterfactualFrontierDerivationV1,
    prior_generation: u64,
    reason: SuffixInvalidationReasonV1,
) -> Vec<InvalidArtifactV1> {
    suffix_outputs(derivation, DependencyClassV1::EndogenousRecomputed)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|producer| InvalidArtifactV1 {
            artifact_class: ENDOGENOUS_ARTIFACT_CLASS_V1.to_owned(),
            schema_id: producer.schema_id,
            artifact_digest: producer.artifact_digest,
            producer: producer.clone(),
            prior_generation,
            reason,
        })
        .collect()
}

/// Ascending unique artifact digests of every frozen and fixed descriptor.
fn retained_descriptors(plan: &CounterfactualPlanV1) -> Vec<[u8; 32]> {
    plan.exogenous_descriptors
        .iter()
        .chain(&plan.fixed_policy_descriptors)
        .map(|descriptor| descriptor.artifact_digest)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn digest_set(digests: impl Iterator<Item = [u8; 32]>) -> Vec<Hash> {
    digests
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(Hash::from_bytes)
        .collect()
}

/// What one Tick is staged from: the plan, the generation, the Tick after the
/// last committed one and the generation's provisional state.
#[derive(Clone, Copy)]
pub(crate) struct TickStageV1<'a> {
    pub(crate) plan: &'a CounterfactualPlanV1,
    pub(crate) generation: ForkGenerationV1,
    pub(crate) tick: u64,
    /// A declared node must lie strictly after this Tick.
    pub(crate) after_tick: u64,
    /// What the generation's earlier Ticks recorded.
    pub(crate) carry: &'a ProvisionalCarryV1,
    /// The Fork head the Tick observes.
    pub(crate) observed_through: Seq,
    /// The retained committed Events of the generation's earlier Ticks.
    pub(crate) window: &'a [Event],
    /// The host's read of Intervention value bytes.
    pub(crate) values: &'a dyn CounterfactualInterventionValueReadPortV1,
}

/// How the coordinator stages each Tick and commits it with the Tick's
/// dependency record.
///
/// Both coordinator slices run one body per operation; a seam supplies only
/// the staging, the parent cut check, and the two commit calls, so every
/// check and the commit outcome mapping are shared. [`RecordingSeamV1`]
/// commits a Generic Fork through the recording port and [`ClassifiedSeamV1`]
/// a classified Fork through the classified port.
pub(crate) trait TickSeamV1<S: ?Sized> {
    /// Stage the Tick of `at` through the shared staging seam, reading the
    /// Fork's inherited prefix through `store`.
    fn stage(
        &mut self,
        store: &S,
        at: &TickStageV1<'_>,
    ) -> Result<(PipelineDraftBatchV1, TickDependencyRecordV1), CounterfactualAdmissionErrorV1>;

    /// Check that the Fork's cut is a counterfactual parent cut of `plan`
    /// before any frontier derivation or staging.
    fn check_parent_cut(
        store: &S,
        plan: &CounterfactualPlanV1,
    ) -> Result<(), CounterfactualAdmissionErrorV1>;

    /// Make the one invalidation commit call.
    fn commit_invalidation(
        &mut self,
        store: &mut S,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualInvalidationOutcomeV1, ClassifiedCounterfactualErrorV1>;

    /// Append one later Tick of `fork` in `generation` under `expected`.
    fn append_tick(
        &mut self,
        store: &mut S,
        fork: TimelineId,
        generation: ForkGenerationV1,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualTickOutcomeV1, ClassifiedCounterfactualErrorV1>;
}

/// The seam of a Generic Fork: drafts with the Tick's dependency record,
/// through the recording port.
pub(crate) struct RecordingSeamV1<'a, T>(pub(crate) &'a mut T);

impl<S, T> TickSeamV1<S> for RecordingSeamV1<'_, T>
where
    S: ?Sized + CounterfactualDependencyRecordingPortV1 + FactualPrefixReadPortV1,
    T: CounterfactualDeclaringTickStagerV1,
{
    fn stage(
        &mut self,
        store: &S,
        at: &TickStageV1<'_>,
    ) -> Result<(PipelineDraftBatchV1, TickDependencyRecordV1), CounterfactualAdmissionErrorV1>
    {
        stage_declared_tick(self.0, store, at)
    }

    fn check_parent_cut(
        store: &S,
        plan: &CounterfactualPlanV1,
    ) -> Result<(), CounterfactualAdmissionErrorV1> {
        recorded_parent_cut(store, plan)
    }

    fn commit_invalidation(
        &mut self,
        store: &mut S,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualInvalidationOutcomeV1, ClassifiedCounterfactualErrorV1> {
        store
            .commit_counterfactual_invalidation_with_dependencies(command, record)
            .map_err(ClassifiedCounterfactualErrorV1::Store)
    }

    fn append_tick(
        &mut self,
        store: &mut S,
        fork: TimelineId,
        _generation: ForkGenerationV1,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualTickOutcomeV1, ClassifiedCounterfactualErrorV1> {
        store
            .append_counterfactual_tick_with_dependencies(fork, expected, drafts, record)
            .map_err(ClassifiedCounterfactualErrorV1::Store)
    }
}

/// The seam of a classified Fork: the recording seam's staging and
/// parent cut check, with every commit made through the classified port under
/// the authority `resolver` lends for that one call.
pub(crate) struct ClassifiedSeamV1<'a, T, R> {
    stager: &'a mut T,
    resolver: &'a mut R,
    plan_digest: Hash,
}

impl<'a, T, R> ClassifiedSeamV1<'a, T, R> {
    /// The classified seam of `plan`, whose digest binds every operation base.
    pub(crate) const fn new(
        stager: &'a mut T,
        resolver: &'a mut R,
        plan: &CounterfactualPlanV1,
    ) -> Self {
        Self {
            stager,
            resolver,
            plan_digest: Hash::from_bytes(plan.plan_digest),
        }
    }
}

impl<S, T, R> TickSeamV1<S> for ClassifiedSeamV1<'_, T, R>
where
    S: ?Sized + ClassifiedCounterfactualStorePortV1 + FactualPrefixReadPortV1,
    T: CounterfactualDeclaringTickStagerV1,
    R: CounterfactualClassifiedSourceResolverV1,
{
    fn stage(
        &mut self,
        store: &S,
        at: &TickStageV1<'_>,
    ) -> Result<(PipelineDraftBatchV1, TickDependencyRecordV1), CounterfactualAdmissionErrorV1>
    {
        stage_declared_tick(self.stager, store, at)
    }

    fn check_parent_cut(
        store: &S,
        plan: &CounterfactualPlanV1,
    ) -> Result<(), CounterfactualAdmissionErrorV1> {
        recorded_parent_cut(store, plan)
    }

    fn commit_invalidation(
        &mut self,
        store: &mut S,
        command: &CounterfactualInvalidationCommandV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualInvalidationOutcomeV1, ClassifiedCounterfactualErrorV1> {
        let generation = command.new_generation();
        let base = operation_base(generation, record.tick(), self.plan_digest);
        let lent = self
            .resolver
            .authority_for(generation.fork, generation)
            .map_err(ClassifiedCounterfactualErrorV1::Provenance)?;
        store.commit_classified_counterfactual_invalidation(command, record, &lent, base)
    }

    fn append_tick(
        &mut self,
        store: &mut S,
        fork: TimelineId,
        generation: ForkGenerationV1,
        expected: &CounterfactualBasisV1,
        drafts: &PipelineDraftBatchV1,
        record: &TickDependencyRecordV1,
    ) -> Result<CounterfactualTickOutcomeV1, ClassifiedCounterfactualErrorV1> {
        let base = operation_base(generation, record.tick(), self.plan_digest);
        let lent = self
            .resolver
            .authority_for(fork, generation)
            .map_err(ClassifiedCounterfactualErrorV1::Provenance)?;
        store.append_classified_counterfactual_tick(fork, expected, drafts, record, &lent, base)
    }
}

/// Domain tag for one classified counterfactual Tick's operation base.
const OPERATION_BASE_DOMAIN: &[u8] = b"pigloros/counterfactual-tick-operation/v1";

/// The operation base of the Tick `tick` committed in `generation` under the
/// plan `plan_digest`: `BLAKE3(domain || fork_id || u64be(generation) ||
/// u64be(tick) || plan_digest)`. The store derives every Event's operation ID
/// from it, and `(fork, generation, tick)` never repeats.
fn operation_base(generation: ForkGenerationV1, tick: u64, plan_digest: Hash) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(OPERATION_BASE_DOMAIN);
    hasher.update(&generation.fork.inner().to_bytes());
    hasher.update(&generation.generation.to_be_bytes());
    hasher.update(&tick.to_be_bytes());
    hasher.update(plan_digest.as_bytes());
    Hash::from_bytes(*hasher.finalize().as_bytes())
}

/// A parent whose cuts the store does not serve is unavailable; any other
/// failed read is a storage failure.
const fn parent_cut_refusal(error: &CoreError) -> CounterfactualAdmissionErrorV1 {
    match error {
        CoreError::ArtifactUnavailable => CounterfactualAdmissionErrorV1::ParentUnavailable,
        _ => STORAGE_FAILURE,
    }
}

/// Require the parent's recorded factual prefix to end a Tick at the plan's
/// cut `Seq`, and that Tick to be the plan's parent cut Tick.
fn recorded_parent_cut<S: ?Sized + FactualPrefixReadPortV1>(
    store: &S,
    plan: &CounterfactualPlanV1,
) -> Result<(), CounterfactualAdmissionErrorV1> {
    let parent = Ulid::from_bytes(plan.parent_timeline_id);
    let cut = store
        .cut_tick_at(
            TimelineId::from_ulid(parent),
            Seq::from_u64(plan.parent_cut_seq),
        )
        .map_err(|error| parent_cut_refusal(&error))?;
    match cut {
        FactualCutV1::Boundary { cut_tick } if cut_tick == plan.parent_cut_tick => Ok(()),
        _ => Err(CounterfactualAdmissionErrorV1::ParentCutNotFound),
    }
}

/// Stage one recomputation Tick with its declared dependencies from staged
/// inputs only.
///
/// This is the shared staging seam of every recomputation Tick, the first
/// one and every later one alike. It returns the first closed error, in this
/// order, and makes no store write before any of it:
///
/// 0. the value bytes of every Intervention the Tick delivers, read and checked
///    before the stager runs ([`delivered_values`]);
/// 1. the stager's own failure ([`CounterfactualAdmissionErrorV1::PluginFailure`]);
///    then a draft, in either form, whose `causation_id` names an Event of the
///    Tick's provisional window
///    (`DependencyDeclarationRejected(BindingMismatch)`);
/// 2. a staged Tick that mixes the records form and the steps form;
/// 3. the drafts as one [`PipelineDraftBatchV1`], rejecting any draft of the
///    reserved [`COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1`] and an Event type
///    longer than [`MAX_FORK_EVENT_TYPE_BYTES_V1`] as
///    `StagedTickRejected(FieldOutOfBounds)`, so every committed Tick stays
///    readable under the suffix recovery read bounds;
///
/// then, for the records form, the declaration as the provisional
/// [`TickDependencyRecordV1`] of `tick` whose every node lies strictly after
/// `after_tick` (the parent cut for the first Tick, the last committed Tick
/// for every later one); and for the steps form, the step order and output
/// authorities, the headroom of the generation's recorded set, the
/// resolution of every declared input against the Fork's inherited prefix
/// and the generation's recorded Driver nodes, and the assembled record.
/// Assembly validates the record as the record contract does, so a record
/// fault precedes the two refusals that follow it: of an input-free step node
/// under `Reject`, then of an Intervention root no declared node consumes.
/// Every node of a steps-form record lies at `tick`, after `after_tick`, except
/// a riding root, which is effective after `after_tick` by construction, so
/// the rule of the records form holds without a separate check. The mixed-form
/// check precedes the draft bounds because the bounds apply to the drafts of
/// the form the stager chose.
pub(super) fn stage_declared_tick<S: ?Sized + FactualPrefixReadPortV1>(
    stager: &mut impl CounterfactualDeclaringTickStagerV1,
    store: &S,
    at: &TickStageV1<'_>,
) -> Result<(PipelineDraftBatchV1, TickDependencyRecordV1), CounterfactualAdmissionErrorV1> {
    let targets = stager.declared_observation().intervention_targets;
    let effective = effective_interventions(at);
    delivered_values(&targets, at.values, effective)
        .and_then(|delivered| {
            stager
                .stage_tick_with_dependencies(&tick_inputs(at, effective, &delivered))
                .or(Err(CounterfactualAdmissionErrorV1::PluginFailure))
        })
        .and_then(|declaration| refuse_window_causation(at.window, declaration))
        .and_then(|declaration| {
            stage_declaration(
                store,
                at.plan,
                at.generation,
                (at.tick, at.after_tick),
                at.carry,
                declaration,
            )
        })
}

/// Read and check, in plan order, the value of every effective Intervention
/// that matches one of the `targets`; no other value is read.
fn delivered_values<'a>(
    targets: &[InterventionTargetV1],
    values: &dyn CounterfactualInterventionValueReadPortV1,
    effective: &'a [InterventionV1],
) -> Result<Vec<DeliveredInterventionV1<'a>>, CounterfactualAdmissionErrorV1> {
    effective
        .iter()
        .filter(|intervention| {
            targets.iter().any(|target| {
                target.matches(intervention.target_schema_id, &intervention.target_field)
            })
        })
        .map(|intervention| delivered_value(values, intervention))
        .collect()
}

/// Read the value of `intervention` and check it.
fn delivered_value<'a>(
    values: &dyn CounterfactualInterventionValueReadPortV1,
    intervention: &'a InterventionV1,
) -> Result<DeliveredInterventionV1<'a>, CounterfactualAdmissionErrorV1> {
    values
        .value_bytes(&intervention.value_digest)
        .map_err(|error| {
            CounterfactualAdmissionErrorV1::Store(CounterfactualStoreErrorV1::from(&error))
        })
        .and_then(|held| {
            held.ok_or(InterventionValueRejectionV1::Missing)
                .and_then(|value| DeliveredInterventionV1::checked(intervention, value.into()))
                .map_err(CounterfactualAdmissionErrorV1::InterventionValueRejected)
        })
}

/// Refuse a draft, of either form, whose causation names a window Event.
///
/// Window Event IDs are store-assigned and differ between runs, so such a link
/// would make the checkpoint chain depend on the run.
fn refuse_window_causation(
    window: &[Event],
    declaration: CounterfactualStagedTickV1,
) -> Result<CounterfactualStagedTickV1, CounterfactualAdmissionErrorV1> {
    let ids: HashSet<EventId> = window.iter().map(|event| event.id).collect();
    let stepped = declaration
        .steps
        .iter()
        .flat_map(|step| step.output.drafts());
    let names_window = declaration
        .drafts
        .iter()
        .chain(stepped)
        .filter_map(|draft| draft.causation_id)
        .any(|id| ids.contains(&id));
    if names_window {
        Err(BINDING_MISMATCH)
    } else {
        Ok(declaration)
    }
}

/// Stage `declaration` in the form it is in.
fn stage_declaration<S: ?Sized + FactualPrefixReadPortV1>(
    store: &S,
    plan: &CounterfactualPlanV1,
    generation: ForkGenerationV1,
    (tick, after_tick): (u64, u64),
    carry: &ProvisionalCarryV1,
    declaration: CounterfactualStagedTickV1,
) -> Result<(PipelineDraftBatchV1, TickDependencyRecordV1), CounterfactualAdmissionErrorV1> {
    if declaration.mixes_forms() {
        return Err(BINDING_MISMATCH);
    }
    if declaration.steps.is_empty() {
        return staged_records(tick, after_tick, declaration);
    }
    StepTickV1 {
        store,
        plan,
        fork: generation.fork,
        tick,
        after_tick,
        carry,
    }
    .stage(declaration.steps)
}

/// A declaration that does not bind the Tick: the two forms mixed, or a step
/// whose authorities do not match its outputs.
const BINDING_MISMATCH: CounterfactualAdmissionErrorV1 =
    CounterfactualAdmissionErrorV1::DependencyDeclarationRejected(
        CounterfactualDependencyErrorV1::BindingMismatch,
    );

/// A declared input that names no recorded node.
const UNRESOLVED_INPUT: CounterfactualAdmissionErrorV1 =
    CounterfactualAdmissionErrorV1::DriverDeclarationRejected(
        FactualDependencyErrorV1::UnresolvedInput,
    );

/// A declared input the Driver could not have read.
const UNDECLARABLE_INPUT: CounterfactualAdmissionErrorV1 =
    CounterfactualAdmissionErrorV1::DriverDeclarationRejected(
        FactualDependencyErrorV1::UndeclarableInput,
    );

/// Stage the records form: bound the drafts, then validate the declaration.
fn staged_records(
    tick: u64,
    after_tick: u64,
    declaration: CounterfactualStagedTickV1,
) -> Result<(PipelineDraftBatchV1, TickDependencyRecordV1), CounterfactualAdmissionErrorV1> {
    let batch = bounded_batch(declaration.drafts)?;
    declared_record(tick, after_tick, declaration.nodes, declaration.edges)
        .map(|record| (batch, record))
}

/// Map a failure of the provisional assembly or of a declared input: a
/// record contract fault is a rejected declaration, every other fault a
/// rejected Driver declaration.
const fn driver_rejection(error: FactualDependencyErrorV1) -> CounterfactualAdmissionErrorV1 {
    match error {
        FactualDependencyErrorV1::Record(record) => {
            CounterfactualAdmissionErrorV1::DependencyDeclarationRejected(record)
        }
        other => CounterfactualAdmissionErrorV1::DriverDeclarationRejected(other),
    }
}

/// The plan's Intervention roots effective at the staged Tick: those riding
/// this record, and those that rode an earlier one.
struct PlanRootsV1<'a> {
    riding: Vec<&'a PlanRootV1>,
    earlier: Vec<&'a PlanRootV1>,
}

impl<'a> PlanRootsV1<'a> {
    /// The `roots` effective at or before `tick`; one riding the record is
    /// effective after `after_tick`.
    fn at(roots: &'a [PlanRootV1], tick: u64, after_tick: u64) -> Self {
        let (riding, earlier) = roots
            .iter()
            .filter(|root| root.root.coordinate.tick() <= tick)
            .partition(|root| root.root.coordinate.tick() > after_tick);
        Self { riding, earlier }
    }

    /// The input a declared digest names, when it is one of these roots.
    fn input(&self, digest: Hash) -> Option<ProvisionalInputV1> {
        let riding = self.riding.iter().position(|root| root.digest == digest);
        let riding = riding.and_then(|index| u32::try_from(index).ok());
        riding.map(ProvisionalInputV1::Root).or_else(|| {
            let mut earlier = self.earlier.iter().copied();
            earlier
                .find(|root| root.digest == digest)
                .map(PlanRootV1::prior)
        })
    }

    /// Whether some riding root is not among the `consumed` source digests.
    fn leaves_unconsumed(&self, consumed: &BTreeSet<Hash>) -> bool {
        self.riding
            .iter()
            .any(|root| !consumed.contains(&root.digest))
    }
}

/// The staging context of one steps-form Tick.
struct StepTickV1<'a, S: ?Sized> {
    store: &'a S,
    plan: &'a CounterfactualPlanV1,
    fork: TimelineId,
    tick: u64,
    after_tick: u64,
    carry: &'a ProvisionalCarryV1,
}

impl<S: ?Sized + FactualPrefixReadPortV1> StepTickV1<'_, S> {
    /// Stage `steps`: bound their drafts, then build and check their record.
    fn stage(
        &self,
        steps: Vec<CounterfactualDeclaredStepV1>,
    ) -> Result<(PipelineDraftBatchV1, TickDependencyRecordV1), CounterfactualAdmissionErrorV1>
    {
        let batch = bounded_batch(step_drafts(&steps))?;
        self.record(steps).map(|record| (batch, record))
    }

    /// The checked record of `steps`, before any store call.
    fn record(
        &self,
        steps: Vec<CounterfactualDeclaredStepV1>,
    ) -> Result<TickDependencyRecordV1, CounterfactualAdmissionErrorV1> {
        ensure_ordered(&steps)?;
        ensure_authorities(&steps)?;
        self.carry.ensure_headroom().map_err(driver_rejection)?;
        let roots = PlanRootsV1::at(self.carry.roots(), self.tick, self.after_tick);
        let record = self.assembled(steps, &roots)?;
        self.refuse_gaps(&record, &roots)?;
        Ok(record)
    }

    /// Resolve every declared input, then assemble the provisional record.
    fn assembled(
        &self,
        steps: Vec<CounterfactualDeclaredStepV1>,
        roots: &PlanRootsV1<'_>,
    ) -> Result<TickDependencyRecordV1, CounterfactualAdmissionErrorV1> {
        ensure_declared_caps(&steps)?;
        let drivers = steps
            .into_iter()
            .map(|step| self.driver(step, roots))
            .collect::<Result<Vec<_>, _>>()?;
        let shape = ProvisionalTickShapeV1 {
            roots: roots.riding.iter().map(|root| root.root.clone()).collect(),
            drivers,
        };
        assemble_provisional_tick(&self.context(roots), &shape).map_err(driver_rejection)
    }

    /// The identity the Tick's nodes share and the plan's authorization of
    /// every Intervention root effective at it.
    fn context(&self, roots: &PlanRootsV1<'_>) -> ProvisionalTickContextV1 {
        let effective = roots.riding.iter().chain(&roots.earlier);
        ProvisionalTickContextV1 {
            fork_id: self.fork,
            tick: self.tick,
            plan_digest: Hash::from_bytes(self.plan.plan_digest),
            root_authorizations: effective
                .map(|root| ProvisionalRootAuthorizationV1 {
                    root: root.digest,
                    authorization_digest: root.authorization,
                })
                .collect(),
        }
    }

    /// One Driver's step with the owner's previous step node and every
    /// declared input resolved.
    fn driver(
        &self,
        step: CounterfactualDeclaredStepV1,
        roots: &PlanRootsV1<'_>,
    ) -> Result<ProvisionalDriverStepV1, CounterfactualAdmissionErrorV1> {
        let previous = self.previous_step(&step.owner)?;
        let authorities = step.output_authorities;
        let mut step_inputs: Vec<ProvisionalInputV1> = previous
            .map(ProvisionalInputV1::Prior)
            .into_iter()
            .collect();
        step_inputs.extend(self.resolve_all(&step.output.step_inputs, roots)?);
        let outputs = step
            .output
            .outputs
            .into_iter()
            .zip(authorities)
            .map(|(declared, authority)| self.output(declared, authority, roots))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ProvisionalDriverStepV1 {
            owner: step.owner,
            scheduler_position: step.scheduler_position,
            policy_identity: step.policy_identity,
            step_inputs,
            outputs,
        })
    }

    /// One output with its declared inputs resolved.
    fn output(
        &self,
        declared: DeclaredOutputV1,
        authority: OutputAuthorityV1,
        roots: &PlanRootsV1<'_>,
    ) -> Result<ProvisionalOutputV1, CounterfactualAdmissionErrorV1> {
        Ok(ProvisionalOutputV1 {
            direct_inputs: self.resolve_all(&declared.direct_inputs, roots)?,
            draft: declared.draft,
            authority,
        })
    }

    /// The owner's latest step node: the generation's own, else the Fork's
    /// inherited prefix's.
    fn previous_step(
        &self,
        owner: &FactualOwnerIdV1,
    ) -> Result<Option<FactualPriorNodeV1>, CounterfactualAdmissionErrorV1> {
        self.carry.step(owner).map_or_else(
            || {
                self.store
                    .last_step_node(self.fork, owner)
                    .map(|found| found.as_ref().map(FactualPriorNodeV1::from_record))
                    .or(Err(STORAGE_FAILURE))
            },
            |node| Ok(Some(node.clone())),
        )
    }

    fn resolve_all(
        &self,
        inputs: &[DirectInputRefV1],
        roots: &PlanRootsV1<'_>,
    ) -> Result<Vec<ProvisionalInputV1>, CounterfactualAdmissionErrorV1> {
        inputs
            .iter()
            .map(|input| match input {
                DirectInputRefV1::CommittedEvent { seq } => self.event(*seq),
                DirectInputRefV1::NodeDigest { digest } => self.digest(*digest, roots),
            })
            .collect()
    }

    /// The node of a committed Event: an Event after the parent cut is the
    /// operation's own and resolves through the carry, one at or before it
    /// through the inherited prefix.
    fn event(&self, seq: Seq) -> Result<ProvisionalInputV1, CounterfactualAdmissionErrorV1> {
        if seq.as_u64() > self.plan.parent_cut_seq {
            let own = self.carry.event(seq);
            return own
                .map(|node| ProvisionalInputV1::Prior(node.clone()))
                .ok_or(UNDECLARABLE_INPUT);
        }
        let found = self
            .store
            .nodes_for_committed_events(self.fork, &[seq])
            .or(Err(STORAGE_FAILURE))?;
        found
            .into_iter()
            .flatten()
            .next()
            .map(|node| ProvisionalInputV1::Prior(FactualPriorNodeV1::from_record(&node)))
            .ok_or(UNRESOLVED_INPUT)
    }

    /// The node of a digest: a plan root, else the carry, else the
    /// inherited prefix.
    fn digest(
        &self,
        digest: Hash,
        roots: &PlanRootsV1<'_>,
    ) -> Result<ProvisionalInputV1, CounterfactualAdmissionErrorV1> {
        let known = roots.input(digest).or_else(|| {
            let carried = self.carry.digest(digest);
            carried.map(|node| ProvisionalInputV1::Prior(node.clone()))
        });
        known.map_or_else(|| self.recorded_digest(digest), Ok)
    }

    fn recorded_digest(
        &self,
        digest: Hash,
    ) -> Result<ProvisionalInputV1, CounterfactualAdmissionErrorV1> {
        let found = self
            .store
            .nodes_by_digest(self.fork, &[digest])
            .or(Err(STORAGE_FAILURE))?;
        found
            .into_iter()
            .flatten()
            .next()
            .map(|(node, _)| ProvisionalInputV1::Prior(FactualPriorNodeV1::from_record(&node)))
            .ok_or(UNRESOLVED_INPUT)
    }

    /// Refuse the record when its graph cannot be derived: an input-free step
    /// node under `Reject`, or an Intervention root no node consumes.
    fn refuse_gaps(
        &self,
        record: &TickDependencyRecordV1,
        roots: &PlanRootsV1<'_>,
    ) -> Result<(), CounterfactualAdmissionErrorV1> {
        let rejecting = matches!(self.plan.unknown_edge_policy, UnknownEdgePolicyV1::Reject);
        let gap = rejecting.then(|| input_free_step(record)).flatten();
        if let Some(consumer) = gap {
            return Err(CounterfactualAdmissionErrorV1::DependencyGraphIncomplete(
                UnknownEdgeCoordinateV1 {
                    consumer,
                    missing_source_digest: None,
                },
            ));
        }
        let consumed: BTreeSet<Hash> = record
            .edges()
            .iter()
            .map(DependencyEdgeRecordV1::source_digest)
            .collect();
        if roots.leaves_unconsumed(&consumed) {
            Err(CounterfactualAdmissionErrorV1::FrontierBindingMismatch)
        } else {
            Ok(())
        }
    }
}

/// The first step node of `record`, in canonical order, that declares no
/// input.
fn input_free_step(record: &TickDependencyRecordV1) -> Option<DependencyNodeV1> {
    let steps = record.nodes().iter().filter(|node| {
        let coordinate = node.coordinate();
        coordinate.scheduler_position() > 0 && coordinate.output_ordinal() == 0
    });
    let mut free = steps.filter(|node| node.input_digests().is_empty());
    free.next().map(|node| {
        let coordinate = node.coordinate();
        DependencyNodeV1 {
            tick: coordinate.tick(),
            scheduler_position: coordinate.scheduler_position(),
            owner_id: coordinate.owner_id().to_owned(),
            output_ordinal: coordinate.output_ordinal(),
            schema_id: coordinate.schema_id(),
            artifact_digest: *coordinate.artifact_digest().as_bytes(),
        }
    })
}

/// The drafts of `steps` in step order, then output order.
fn step_drafts(steps: &[CounterfactualDeclaredStepV1]) -> Vec<EventDraft> {
    steps
        .iter()
        .flat_map(|step| {
            step.output
                .outputs
                .iter()
                .map(|declared| declared.draft.clone())
        })
        .collect()
}

/// The sort key of a declared step.
const fn step_key(step: &CounterfactualDeclaredStepV1) -> (u32, &FactualOwnerIdV1) {
    (step.scheduler_position, &step.owner)
}

/// Require every step at a scheduler position of at least one, strictly
/// ascending by scheduler position then owner.
fn ensure_ordered(
    steps: &[CounterfactualDeclaredStepV1],
) -> Result<(), CounterfactualAdmissionErrorV1> {
    if steps.iter().any(|step| step.scheduler_position == 0) {
        return Err(rejected(CounterfactualDependencyErrorV1::FieldOutOfBounds));
    }
    steps
        .windows(2)
        .try_for_each(|pair| match step_key(&pair[0]).cmp(&step_key(&pair[1])) {
            Ordering::Less => Ok(()),
            Ordering::Equal => Err(rejected(CounterfactualDependencyErrorV1::DuplicateIdentity)),
            Ordering::Greater => Err(rejected(CounterfactualDependencyErrorV1::NonCanonicalOrder)),
        })
}

/// A rejected staged declaration.
const fn rejected(error: CounterfactualDependencyErrorV1) -> CounterfactualAdmissionErrorV1 {
    CounterfactualAdmissionErrorV1::DependencyDeclarationRejected(error)
}

/// Require one output authority for every output of every step.
fn ensure_authorities(
    steps: &[CounterfactualDeclaredStepV1],
) -> Result<(), CounterfactualAdmissionErrorV1> {
    let matched = steps
        .iter()
        .all(|step| step.output_authorities.len() == step.output.outputs.len());
    if matched {
        Ok(())
    } else {
        Err(BINDING_MISMATCH)
    }
}

/// Refuse a Driver that declared more inputs than a node may hold.
fn ensure_declared_caps(
    steps: &[CounterfactualDeclaredStepV1],
) -> Result<(), CounterfactualAdmissionErrorV1> {
    if steps.iter().all(within_declared_caps) {
        Ok(())
    } else {
        Err(rejected(CounterfactualDependencyErrorV1::FieldOutOfBounds))
    }
}

/// Whether `step` declares no more inputs than its step node and output
/// nodes may hold.
fn within_declared_caps(step: &CounterfactualDeclaredStepV1) -> bool {
    let output = &step.output;
    let direct = output
        .outputs
        .iter()
        .all(|declared| declared.direct_inputs.len() <= MAX_OUTPUT_DIRECT_INPUTS_V1);
    output.step_inputs.len() <= MAX_STEP_INPUTS_PER_DRIVER_V1 && direct
}

/// Validate one declaration as the provisional record of `tick` whose nodes
/// all lie strictly after `after_tick`.
///
/// The record contract bounds a root node at or before `tick` and every
/// other node at exactly `tick`; the coordinator requires every node Tick to
/// be strictly after `after_tick`.
fn declared_record(
    tick: u64,
    after_tick: u64,
    nodes: Vec<DependencyNodeRecordV1>,
    edges: Vec<DependencyEdgeRecordV1>,
) -> Result<TickDependencyRecordV1, CounterfactualAdmissionErrorV1> {
    TickDependencyRecordV1::try_new(tick, RecordedNodeOriginV1::Provisional, nodes, edges)
        .and_then(|record| {
            if record
                .nodes()
                .iter()
                .all(|node| node.coordinate().tick() > after_tick)
            {
                Ok(record)
            } else {
                Err(CounterfactualDependencyErrorV1::BindingMismatch)
            }
        })
        .map_err(CounterfactualAdmissionErrorV1::DependencyDeclarationRejected)
}

/// The plan's Interventions effective at or before the Tick of `at`.
fn effective_interventions<'a>(at: &TickStageV1<'a>) -> &'a [InterventionV1] {
    let interventions = &at.plan.interventions;
    let end = interventions.partition_point(|intervention| intervention.effective_tick <= at.tick);
    &interventions[..end]
}

/// The staged inputs of a Tick: its `effective` Interventions, those it
/// `delivered`, and the plan's frozen descriptors.
fn tick_inputs<'a>(
    at: &TickStageV1<'a>,
    effective: &'a [InterventionV1],
    delivered: &'a [DeliveredInterventionV1<'a>],
) -> CounterfactualTickInputsV1<'a> {
    let plan = at.plan;
    CounterfactualTickInputsV1::new(
        at.generation,
        at.tick,
        effective,
        delivered,
        &plan.exogenous_descriptors,
        &plan.fixed_policy_descriptors,
        at.observed_through,
        at.window,
    )
}

/// Bound `drafts` as one batch, then reject the reserved checkpoint type and
/// an Event type over [`MAX_FORK_EVENT_TYPE_BYTES_V1`].
fn bounded_batch(
    drafts: Vec<EventDraft>,
) -> Result<PipelineDraftBatchV1, CounterfactualAdmissionErrorV1> {
    PipelineDraftBatchV1::try_new(drafts)
        .map_err(CounterfactualAdmissionErrorV1::StagedTickRejected)
        .and_then(|batch| {
            if batch.drafts().iter().any(is_reserved_draft) {
                Err(CounterfactualAdmissionErrorV1::ReservedEventType)
            } else if batch
                .drafts()
                .iter()
                .any(|draft| draft.event_type.as_str().len() > MAX_FORK_EVENT_TYPE_BYTES_V1)
            {
                Err(CounterfactualAdmissionErrorV1::StagedTickRejected(
                    PipelineContractErrorV1::FieldOutOfBounds,
                ))
            } else {
                Ok(batch)
            }
        })
}

/// Whether `draft` uses the coordinator-reserved checkpoint Event type.
fn is_reserved_draft(draft: &EventDraft) -> bool {
    draft.event_type.as_str() == COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::cell::Cell;

    use pos_core::factual_dependency::BoundFactualNodeV1;
    use pos_core::{
        CanonicalBytes, CoreError, EntityId, FactualFoldCursorV1, FactualFoldWindowV1,
        FactualHeadV1, FactualNextSegmentV1, Kind, RecordedSetCountsV1,
        MAX_RECORDED_DEPENDENCY_NODES_V1, MAX_TICK_DEPENDENCY_NODES_V1,
    };

    use super::*;

    const PLAN: Hash = Hash::from_bytes([7; 32]);

    fn at(fork: u128, generation: u64) -> ForkGenerationV1 {
        ForkGenerationV1 {
            fork: TimelineId::from_ulid(Ulid::from(fork)),
            generation,
        }
    }

    #[test]
    fn the_operation_base_hashes_its_domain_and_fields_in_order() {
        let generation = at(0x51, 3);
        let fork = generation.fork.inner().to_bytes();
        let generation_be = 3_u64.to_be_bytes();
        let tick_be = 17_u64.to_be_bytes();
        let parts: [&[u8]; 5] = [
            b"pigloros/counterfactual-tick-operation/v1",
            &fork,
            &generation_be,
            &tick_be,
            PLAN.as_bytes(),
        ];
        let expected = Hash::from_bytes(*blake3::hash(&parts.concat()).as_bytes());
        let base = operation_base(generation, 17, PLAN);
        assert_eq!(base, expected, "the documented operation base");
    }

    #[test]
    fn the_operation_base_binds_the_fork_generation_tick_and_plan() {
        let base = operation_base(at(0x51, 3), 17, PLAN);
        let others = [
            operation_base(at(0x52, 3), 17, PLAN),
            operation_base(at(0x51, 4), 17, PLAN),
            operation_base(at(0x51, 3), 18, PLAN),
            operation_base(at(0x51, 3), 17, Hash::from_bytes([8; 32])),
            // The generation and the Tick have fixed positions.
            operation_base(at(0x51, 17), 3, PLAN),
        ];
        for other in others {
            assert_ne!(other, base, "every input binds the operation base");
        }
    }

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn intervention(effective_tick: u64, ordinal: u32, id: u8) -> InterventionV1 {
        InterventionV1 {
            intervention_id: [id; 16],
            target_schema_id: 7,
            target_entity_id: "body".to_owned(),
            target_field: "velocity".to_owned(),
            operation: pos_conformance::counterfactual::InterventionOperationV1::AssignValue,
            value_digest: [2; 32],
            effective_tick,
            ordinal,
            principal_id: "principal:operator".to_owned(),
            capability: "intervene".to_owned(),
            consent_epoch: 3,
            consent_decision_digest: [4; 32],
            rationale: "what if".to_owned(),
            provenance_digest: [6; 32],
        }
    }

    fn interventions() -> [InterventionV1; 3] {
        [
            intervention(11, 0, 1),
            intervention(11, 1, 2),
            intervention(13, 0, 3),
        ]
    }

    fn keys(roots: &[&PlanRootV1]) -> Vec<(u64, u32, u32)> {
        roots
            .iter()
            .map(|root| {
                let at = &root.root.coordinate;
                (at.tick(), at.scheduler_position(), at.output_ordinal())
            })
            .collect()
    }

    fn carry() -> ProvisionalCarryV1 {
        ProvisionalCarryV1::new(&interventions())
    }

    #[test]
    fn two_interventions_of_one_tick_ride_with_distinct_ordinals() {
        let carry = carry();
        let roots = PlanRootsV1::at(carry.roots(), 11, 9);
        assert_eq!(keys(&roots.riding), vec![(11, 0, 0), (11, 0, 1)]);
        assert!(roots.earlier.is_empty());
        assert_ne!(roots.riding[0].digest, roots.riding[1].digest);
    }

    #[test]
    fn roots_after_the_staged_tick_are_left_out_and_earlier_roots_are_priors() {
        let carry = carry();
        let roots = PlanRootsV1::at(carry.roots(), 13, 11);
        assert_eq!(keys(&roots.riding), vec![(13, 0, 0)]);
        assert_eq!(keys(&roots.earlier), vec![(11, 0, 0), (11, 0, 1)]);
        let none = PlanRootsV1::at(carry.roots(), 10, 9);
        assert!(none.riding.is_empty() && none.earlier.is_empty());
    }

    #[test]
    fn an_intervention_that_is_not_valid_has_no_root() {
        let mut invalid = intervention(12, 0, 4);
        invalid.target_schema_id = 0;
        let carry = ProvisionalCarryV1::new(&[intervention(11, 0, 1), invalid]);
        assert_eq!(carry.roots().len(), 1);
    }

    #[test]
    fn a_declared_digest_names_a_riding_or_an_earlier_root() -> TestResult {
        let carry = carry();
        let roots = PlanRootsV1::at(carry.roots(), 13, 11);
        let riding = roots.riding[0].digest;
        let earlier = roots.earlier[1].digest;
        assert!(matches!(
            roots.input(riding),
            Some(ProvisionalInputV1::Root(0))
        ));
        let Some(ProvisionalInputV1::Prior(prior)) = roots.input(earlier) else {
            return Err("an earlier root is a prior node".into());
        };
        assert_eq!(prior.coordinate().output_ordinal(), 1);
        assert_eq!(prior.coordinate().artifact_digest(), earlier);
        assert!(roots.input(Hash::from_bytes([0xee; 32])).is_none());
        Ok(())
    }

    #[test]
    fn every_riding_root_must_be_consumed() {
        let carry = carry();
        let roots = PlanRootsV1::at(carry.roots(), 11, 9);
        let first = roots.riding[0].digest;
        let second = roots.riding[1].digest;
        let cases = [
            (vec![first, second], false),
            (vec![first], true),
            (vec![second], true),
            (Vec::new(), true),
        ];
        for (consumed, unconsumed) in cases {
            let consumed: BTreeSet<Hash> = consumed.into_iter().collect();
            assert_eq!(roots.leaves_unconsumed(&consumed), unconsumed);
        }
        let none = PlanRootsV1::at(carry.roots(), 12, 11);
        assert!(!none.leaves_unconsumed(&BTreeSet::new()));
    }

    /// A prefix store that finds nothing and counts the reads it answers.
    #[derive(Default)]
    struct Counting {
        reads: Cell<usize>,
    }

    impl Counting {
        fn answered<T>(&self, value: T) -> T {
            self.reads.set(self.reads.get() + 1);
            value
        }

        fn unused<T>() -> Result<T, CoreError> {
            Err(CoreError::Storage("unused read".to_owned()))
        }
    }

    impl FactualPrefixReadPortV1 for Counting {
        fn last_committed_factual_tick(&self, _: TimelineId) -> Result<FactualHeadV1, CoreError> {
            Self::unused()
        }

        fn cut_tick_at(&self, _: TimelineId, _: Seq) -> Result<FactualCutV1, CoreError> {
            Self::unused()
        }

        fn nodes_for_committed_events(
            &self,
            _: TimelineId,
            seqs: &[Seq],
        ) -> Result<Vec<Option<DependencyNodeRecordV1>>, CoreError> {
            Ok(self.answered(vec![None; seqs.len()]))
        }

        fn nodes_by_digest(
            &self,
            _: TimelineId,
            digests: &[Hash],
        ) -> Result<Vec<Option<BoundFactualNodeV1>>, CoreError> {
            Ok(self.answered(vec![None; digests.len()]))
        }

        fn last_step_node(
            &self,
            _: TimelineId,
            _: &FactualOwnerIdV1,
        ) -> Result<Option<DependencyNodeRecordV1>, CoreError> {
            Ok(self.answered(None))
        }

        fn factual_set_counts(&self, _: TimelineId) -> Result<RecordedSetCountsV1, CoreError> {
            Self::unused()
        }

        fn next_factual_segment(&self, _: TimelineId) -> Result<FactualNextSegmentV1, CoreError> {
            Self::unused()
        }

        fn fold_cursor(&self, _: TimelineId) -> Result<Option<FactualFoldCursorV1>, CoreError> {
            Self::unused()
        }

        fn fold_window(
            &self,
            _: TimelineId,
            _: Seq,
            _: Seq,
        ) -> Result<FactualFoldWindowV1, CoreError> {
            Self::unused()
        }
    }

    fn plan() -> CounterfactualPlanV1 {
        CounterfactualPlanV1 {
            plan_id: [1; 16],
            room_id: String::new(),
            room_digest: [0; 32],
            parent_timeline_id: [0; 16],
            parent_cut_seq: 50,
            parent_cut_tick: 10,
            parent_cut_digest: [0; 32],
            first_tick: 11,
            horizon_tick: 20,
            interventions: vec![intervention(11, 0, 1)],
            exogenous_descriptors: Vec::new(),
            fixed_policy_descriptors: Vec::new(),
            classification_bundle_digest: [0; 32],
            unknown_edge_policy: UnknownEdgePolicyV1::Reject,
            execution_profile: PlanExecutionProfileRefV1 {
                profile_id: String::new(),
                semantic_version: String::new(),
                profile_digest: [0; 32],
            },
            trust_policy: PlanTrustPolicyRefV1 {
                policy_id: String::new(),
                epoch: 1,
                snapshot_digest: [0; 32],
            },
            plugin_composition_digest: [0; 32],
            scheduler_digest: [0; 32],
            numeric_profile_digest: [0; 32],
            budget_digest: [0; 32],
            failure_policy_digest: [0; 32],
            replay_claim: ReplayClaimV1::Exact,
            previous_plan_digest: None,
            plan_digest: [7; 32],
        }
    }

    /// A step at position one that reads `input` as a step input.
    fn step_reading(input: Hash) -> CounterfactualDeclaredStepV1 {
        let draft = EventDraft::new(
            EntityId::from_ulid(Ulid::from(9_u128)),
            Kind::new("tick.event"),
            CanonicalBytes::from_vec(vec![1]),
        );
        CounterfactualDeclaredStepV1 {
            owner: FactualOwnerIdV1::new("a".to_owned()),
            scheduler_position: 1,
            policy_identity: Hash::from_bytes([3; 32]),
            output: StepOutput {
                step_inputs: vec![DirectInputRefV1::NodeDigest { digest: input }],
                outputs: vec![DeclaredOutputV1 {
                    draft,
                    direct_inputs: Vec::new(),
                }],
            },
            output_authorities: vec![OutputAuthorityV1::Authoritative],
        }
    }

    /// A carry of the plan's one Intervention whose set holds `extra` nodes
    /// more than leave room for one worst-case Tick.
    fn carry_with_nodes(extra: usize) -> ProvisionalCarryV1 {
        let counts = RecordedSetCountsV1 {
            nodes: MAX_RECORDED_DEPENDENCY_NODES_V1 - MAX_TICK_DEPENDENCY_NODES_V1 + extra,
            edges: 0,
            inputs: 0,
        };
        ProvisionalCarryV1::with_counts(&[intervention(11, 0, 1)], counts)
    }

    /// Stage `step` at Tick 11 over `carry` and `store`.
    fn staged(
        carry: &ProvisionalCarryV1,
        store: &Counting,
        step: CounterfactualDeclaredStepV1,
    ) -> Result<TickDependencyRecordV1, CounterfactualAdmissionErrorV1> {
        let plan = plan();
        StepTickV1 {
            store,
            plan: &plan,
            fork: TimelineId::from_ulid(Ulid::from(1_u128)),
            tick: 11,
            after_tick: 10,
            carry,
        }
        .record(vec![step])
    }

    const EXHAUSTED: CounterfactualAdmissionErrorV1 =
        CounterfactualAdmissionErrorV1::DriverDeclarationRejected(
            FactualDependencyErrorV1::SetExhausted,
        );

    #[test]
    fn a_full_generation_set_refuses_every_step_before_any_store_call() {
        let carry = carry_with_nodes(1);
        let root = carry.roots()[0].digest;
        let unknown = Hash::from_bytes([0xee; 32]);
        for input in [root, unknown] {
            let store = Counting::default();
            let result = staged(&carry, &store, step_reading(input));
            assert_eq!(result.err(), Some(EXHAUSTED));
            assert_eq!(store.reads.get(), 0);
        }
    }

    #[test]
    fn a_set_with_room_for_one_more_tick_resolves_the_step() {
        let carry = carry_with_nodes(0);
        let store = Counting::default();
        let unresolved = staged(&carry, &store, step_reading(Hash::from_bytes([0xee; 32])));
        assert_eq!(unresolved.err(), Some(UNRESOLVED_INPUT));
        assert_eq!(
            store.reads.get(),
            2,
            "the owner's step node, then the digest"
        );
    }

    #[test]
    fn a_set_with_room_for_one_more_tick_records_the_step() -> TestResult {
        let carry = carry_with_nodes(0);
        let store = Counting::default();
        let root = carry.roots()[0].digest;
        let record = staged(&carry, &store, step_reading(root))?;
        assert_eq!(record.nodes().len(), 3);
        assert_eq!(store.reads.get(), 1);
        Ok(())
    }
}
