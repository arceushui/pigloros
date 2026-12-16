//! The run of one counterfactual Fork member, one guarded step per call.
//!
//! Every function here runs inside one lending of the erasure host's
//! counterfactual store, so it holds no fence, worker or claim record. The
//! steps are the dry run of the first generation ([`MemberExecutionV1::declare`]),
//! the publication of its facts ([`MemberExecutionV1::publish`]), admission
//! ([`MemberExecutionV1::admit`]) and bounded suffix steps
//! ([`MemberExecutionV1::suffix_step`]). Each engine outcome maps to one
//! [`StepFailureV1`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};

use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_conformance::UnknownEdgePolicyV1;
use pos_core::{
    ConsentCapabilityToken, ConsentError, ConsentGate, CoreError,
    CounterfactualDependencyReadPortV1, CounterfactualFactsV1, CounterfactualGenerationReceiptV1,
    CounterfactualStoreErrorV1, CounterfactualStorePortV1, DependencyEdgeRecordV1,
    DependencyNodeRecordV1, DependencyPageRequestV1, DependencyPageV1, EntityId, Event,
    EventReadBounds, ForkGenerationV1, Hash, InvalidationConflictV1, Kind, Seq, SeqRange,
    TimelineId, MAX_FORK_EVENT_TYPE_BYTES_V1,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualAdmissionErrorV1, CounterfactualAdmissionRequestV1, CounterfactualCoordinatorV1,
    CounterfactualForkAppendAuthorityV1, CounterfactualFrontierDerivationV1,
    CounterfactualFrontierSourceV1, CounterfactualInterventionAuthorityV1,
    CounterfactualPendingCommitV1, GenericForksOnlyV1,
};
use pos_runtime::counterfactual::declared_generation::declare_generation;
use pos_runtime::counterfactual::host_ports::{
    fork_ancestry_over, CounterfactualEventReadPortV1, CounterfactualHostPortsV1,
};
use pos_runtime::counterfactual::registry_stager::RegistryBackedStagerV1;
use pos_runtime::counterfactual::suffix::{
    CounterfactualSuffixErrorV1, CounterfactualSuffixFailureV1, CounterfactualSuffixRequestV1,
    CounterfactualSuffixStepV1,
};
use pos_runtime::PluginRegistry;
use pos_time::counterfactual::dependency_graph::DependencyGraphBoundsV1;
use pos_time::counterfactual::prefix_seeded_source::PrefixSeededFrontierSourceV1;
use ulid::Ulid;

const PREFIX_EVENT_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const PREFIX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const PREFIX_EVENTS: usize = 10_000;
const PREFIX_READ_BOUNDS: EventReadBounds = EventReadBounds::new_with_total_bytes(
    PREFIX_EVENT_PAYLOAD_BYTES,
    MAX_FORK_EVENT_TYPE_BYTES_V1,
    usize::MAX,
    PREFIX_EVENTS,
    PREFIX_TOTAL_BYTES,
);

/// The registry consent gate of one Fork run.
///
/// It refuses every draft once either claimed consent no longer stands, and
/// while both stand it permits a draft only for an entity in its permitted
/// set. It checks no modality and no expiry.
#[derive(Debug)]
pub struct ForkConsentGateV1 {
    standing: AtomicBool,
    permitted: BTreeSet<EntityId>,
}

impl ForkConsentGateV1 {
    /// Build a gate that permits drafts about `permitted`, with both consents
    /// standing.
    #[must_use]
    pub fn new(permitted: impl IntoIterator<Item = EntityId>) -> Self {
        Self {
            standing: AtomicBool::new(true),
            permitted: permitted.into_iter().collect(),
        }
    }

    /// Record whether both claimed consents stand, as the guarded check read
    /// them.
    pub fn set_standing(&self, standing: bool) {
        self.standing.store(standing, Ordering::SeqCst);
    }
}

impl ConsentGate for ForkConsentGateV1 {
    fn check_consent(
        &self,
        _timeline_id: TimelineId,
        _subject: EntityId,
        _event_type: &Kind,
        _timeline_head: u64,
        _now_secs: u64,
    ) -> Result<ConsentCapabilityToken, ConsentError> {
        Err(ConsentError::NoConsent)
    }

    fn authorize_event(
        &self,
        _timeline_id: TimelineId,
        subject: EntityId,
        _event_type: &Kind,
        _timeline_head: u64,
        _now_secs: u64,
    ) -> Result<(), ConsentError> {
        if !self.standing.load(Ordering::SeqCst) {
            Err(ConsentError::Revoked)
        } else if self.permitted.contains(&subject) {
            Ok(())
        } else {
            Err(ConsentError::NoConsent)
        }
    }
}

/// The closed `failure.code` values a member run can end with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureCodeV1 {
    /// The staged run differs from the declared one, or the engine could not
    /// complete the generation.
    CounterfactualIncomplete,
    /// A step node declares no input under the reject policy.
    DependencyGraphIncomplete,
    /// The profile, trust policy or composition changed.
    IncompatibleProfile,
    /// A frozen artifact is unavailable.
    ArtifactMissing,
    /// A frozen artifact is not the plan's.
    ArtifactUntrusted,
    /// The plan asks for a stronger replay claim than the host holds.
    ReplayClaimInsufficient,
    /// A persisted fact moved while the step ran.
    AppendConflict,
    /// An input was erased.
    InputDeleted,
    /// The Principal or capability is not authorized.
    Unauthorized,
    /// The consent decision is invalid.
    ConsentInvalid,
    /// The store is temporarily unavailable.
    TemporarilyUnavailable,
    /// A failure with no more specific closed code.
    InternalSafeFailure,
}

/// How a member ends once a step cannot continue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailureAnswerV1 {
    /// The member ends with `code`.
    Code {
        /// The closed code.
        code: FailureCodeV1,
        /// Whether the client may retry the request.
        retryable: bool,
    },
    /// The member ends `input-deleted` when its Fork Timeline or parent is
    /// erased, and `internal-safe-failure` otherwise.
    InputDeletedIfErased,
}

impl FailureAnswerV1 {
    const fn code(code: FailureCodeV1) -> Self {
        Self::Code {
            code,
            retryable: false,
        }
    }
}

const INTERNAL: FailureAnswerV1 = FailureAnswerV1::code(FailureCodeV1::InternalSafeFailure);
const INCOMPLETE: FailureAnswerV1 = FailureAnswerV1::code(FailureCodeV1::CounterfactualIncomplete);
const TEMPORARILY_UNAVAILABLE: FailureAnswerV1 = FailureAnswerV1::Code {
    code: FailureCodeV1::TemporarilyUnavailable,
    retryable: true,
};

/// Why a step stopped, and what the worker does next.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StepFailureV1 {
    /// Call the same step again, up to the worker's retry bound, then end the
    /// member with `then`.
    Retry {
        /// The answer after the last attempt.
        then: FailureAnswerV1,
    },
    /// Resolve the pending commit with [`resolve_pending`], up to the worker's
    /// retry bound, then end the member with `then`.
    ResolvePending {
        /// The commit whose outcome is unknown.
        pending: CounterfactualPendingCommitV1,
        /// The answer after the last attempt.
        then: FailureAnswerV1,
    },
    /// The store's mode binding is stale: write nothing and stop the process.
    StaleStop,
    /// The member ends with this answer.
    Terminal(FailureAnswerV1),
}

const fn conflict_answer(conflict: InvalidationConflictV1) -> FailureAnswerV1 {
    match conflict {
        InvalidationConflictV1::ErasureEpoch => FailureAnswerV1::code(FailureCodeV1::InputDeleted),
        InvalidationConflictV1::TrustEpoch => {
            FailureAnswerV1::code(FailureCodeV1::IncompatibleProfile)
        }
        InvalidationConflictV1::DependencyGraphDigest => INCOMPLETE,
        _ => FailureAnswerV1::Code {
            code: FailureCodeV1::AppendConflict,
            retryable: true,
        },
    }
}

impl From<CounterfactualStoreErrorV1> for StepFailureV1 {
    fn from(error: CounterfactualStoreErrorV1) -> Self {
        match error {
            CounterfactualStoreErrorV1::StorageFailure
            | CounterfactualStoreErrorV1::OutcomeUnknown => Self::Retry {
                then: TEMPORARILY_UNAVAILABLE,
            },
            CounterfactualStoreErrorV1::ModeBindingStale => Self::StaleStop,
            CounterfactualStoreErrorV1::ForkNotFound => {
                Self::Terminal(FailureAnswerV1::InputDeletedIfErased)
            }
            _ => Self::Terminal(INTERNAL),
        }
    }
}

impl From<CoreError> for StepFailureV1 {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::TimelineNotFound(_) => Self::Terminal(FailureAnswerV1::InputDeletedIfErased),
            CoreError::Storage(_) => Self::Retry {
                then: TEMPORARILY_UNAVAILABLE,
            },
            _ => Self::Terminal(INTERNAL),
        }
    }
}

const fn profile_code(error: &CounterfactualAdmissionErrorV1) -> Option<FailureCodeV1> {
    match error {
        CounterfactualAdmissionErrorV1::IncompatibleExecutionProfile
        | CounterfactualAdmissionErrorV1::TrustPolicyMismatch
        | CounterfactualAdmissionErrorV1::PluginCompositionMismatch => {
            Some(FailureCodeV1::IncompatibleProfile)
        }
        CounterfactualAdmissionErrorV1::FrozenArtifactMissing => {
            Some(FailureCodeV1::ArtifactMissing)
        }
        CounterfactualAdmissionErrorV1::FrozenArtifactDigestMismatch => {
            Some(FailureCodeV1::ArtifactUntrusted)
        }
        CounterfactualAdmissionErrorV1::ReplayClaimInsufficient => {
            Some(FailureCodeV1::ReplayClaimInsufficient)
        }
        _ => None,
    }
}

const fn authority_code(error: &CounterfactualAdmissionErrorV1) -> Option<FailureCodeV1> {
    match error {
        CounterfactualAdmissionErrorV1::UnauthorizedIntervention => {
            Some(FailureCodeV1::Unauthorized)
        }
        CounterfactualAdmissionErrorV1::ConsentInvalid => Some(FailureCodeV1::ConsentInvalid),
        CounterfactualAdmissionErrorV1::DependencyGraphIncomplete(_) => {
            Some(FailureCodeV1::DependencyGraphIncomplete)
        }
        _ => None,
    }
}

const fn incomplete_code(error: &CounterfactualAdmissionErrorV1) -> Option<FailureCodeV1> {
    match error {
        CounterfactualAdmissionErrorV1::UnknownDependencyEdge(_)
        | CounterfactualAdmissionErrorV1::DependencyGraphInvalid
        | CounterfactualAdmissionErrorV1::Frontier(_)
        | CounterfactualAdmissionErrorV1::FrontierBindingMismatch
        | CounterfactualAdmissionErrorV1::FrontierOutOfRange
        | CounterfactualAdmissionErrorV1::Invalidation(_)
        | CounterfactualAdmissionErrorV1::PluginFailure
        | CounterfactualAdmissionErrorV1::StagedTickRejected(_)
        | CounterfactualAdmissionErrorV1::ReservedEventType
        | CounterfactualAdmissionErrorV1::DependencyDeclarationRejected(_)
        | CounterfactualAdmissionErrorV1::DriverDeclarationRejected(_) => {
            Some(FailureCodeV1::CounterfactualIncomplete)
        }
        _ => None,
    }
}

fn admission_answer(error: &CounterfactualAdmissionErrorV1) -> FailureAnswerV1 {
    if matches!(error, CounterfactualAdmissionErrorV1::ParentCutNotFound) {
        return FailureAnswerV1::InputDeletedIfErased;
    }
    profile_code(error)
        .or_else(|| authority_code(error))
        .or_else(|| incomplete_code(error))
        .map_or(INTERNAL, FailureAnswerV1::code)
}

impl From<CounterfactualAdmissionErrorV1> for StepFailureV1 {
    fn from(error: CounterfactualAdmissionErrorV1) -> Self {
        match error {
            CounterfactualAdmissionErrorV1::Store(store) => Self::from(store),
            CounterfactualAdmissionErrorV1::InvalidationConflict(
                InvalidationConflictV1::DependencyGraphDigest,
            ) => Self::Terminal(INCOMPLETE),
            CounterfactualAdmissionErrorV1::InvalidationConflict(conflict) => Self::Retry {
                then: conflict_answer(conflict),
            },
            CounterfactualAdmissionErrorV1::CommitOutcomeUnknown(pending) => Self::ResolvePending {
                pending,
                then: TEMPORARILY_UNAVAILABLE,
            },
            other => Self::Terminal(admission_answer(&other)),
        }
    }
}

impl From<Box<CounterfactualAdmissionErrorV1>> for StepFailureV1 {
    fn from(error: Box<CounterfactualAdmissionErrorV1>) -> Self {
        Self::from(*error)
    }
}

impl From<CounterfactualSuffixErrorV1> for StepFailureV1 {
    fn from(error: CounterfactualSuffixErrorV1) -> Self {
        match error {
            CounterfactualSuffixErrorV1::ParentCutNotFound => {
                Self::Terminal(FailureAnswerV1::InputDeletedIfErased)
            }
            CounterfactualSuffixErrorV1::InvalidationConflict(conflict) => {
                Self::Terminal(conflict_answer(conflict))
            }
            CounterfactualSuffixErrorV1::Store(store) => Self::from(store),
            CounterfactualSuffixErrorV1::TickOutcomeUnknown => Self::Retry {
                then: TEMPORARILY_UNAVAILABLE,
            },
            _ => Self::Terminal(INTERNAL),
        }
    }
}

impl From<&CounterfactualSuffixFailureV1> for StepFailureV1 {
    fn from(failure: &CounterfactualSuffixFailureV1) -> Self {
        match failure {
            CounterfactualSuffixFailureV1::InvalidationConflict(conflict) => {
                Self::Terminal(conflict_answer(*conflict))
            }
            CounterfactualSuffixFailureV1::DependencyGraphIncomplete(_) => Self::Terminal(
                FailureAnswerV1::code(FailureCodeV1::DependencyGraphIncomplete),
            ),
            CounterfactualSuffixFailureV1::AtomicCommitFailed => Self::Retry {
                then: FailureAnswerV1::InputDeletedIfErased,
            },
            _ => Self::Terminal(INCOMPLETE),
        }
    }
}

/// The first generation's declared graph, and the facts published with it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclaredGenerationV1 {
    /// The frontier and provisional outputs derived from the declared graph.
    pub derivation: CounterfactualFrontierDerivationV1,
    /// The facts to publish before admission.
    pub facts: CounterfactualFactsV1,
}

struct ReadView<'a>(&'a dyn CounterfactualHostPortsV1);

impl CounterfactualDependencyReadPortV1 for ReadView<'_> {
    fn read_dependency_nodes(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, CounterfactualStoreErrorV1> {
        self.0.read_dependency_nodes(request)
    }

    fn read_dependency_edges(
        &self,
        request: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, CounterfactualStoreErrorV1> {
        self.0.read_dependency_edges(request)
    }
}

struct PrecomputedFrontierV1(CounterfactualFrontierDerivationV1);

impl CounterfactualFrontierSourceV1 for PrecomputedFrontierV1 {
    fn derive_frontier(
        &mut self,
        _plan: &CounterfactualPlanV1,
        _frontier_id: [u8; 16],
        _provenance_digest: [u8; 32],
    ) -> Result<CounterfactualFrontierDerivationV1, CounterfactualAdmissionErrorV1> {
        Ok(self.0.clone())
    }
}

const fn first_generation(fork: TimelineId) -> ForkGenerationV1 {
    ForkGenerationV1 {
        fork,
        generation: 1,
    }
}

fn candidate_ticks(plan: &CounterfactualPlanV1) -> Vec<u64> {
    let earliest = plan
        .interventions
        .iter()
        .map(|intervention| intervention.effective_tick)
        .min()
        .unwrap_or(plan.first_tick);
    match plan.unknown_edge_policy {
        UnknownEdgePolicyV1::FullSuffixFromCut if plan.first_tick != earliest => {
            vec![earliest, plan.first_tick]
        }
        _ => vec![earliest],
    }
}

fn read_prefix(
    ports: &dyn CounterfactualHostPortsV1,
    plan: &CounterfactualPlanV1,
) -> Result<Vec<Event>, CoreError> {
    let parent = TimelineId::from_ulid(Ulid::from_bytes(plan.parent_timeline_id));
    let range = SeqRange::bounded(Seq::from_u64(1), Seq::from_u64(plan.parent_cut_seq));
    CounterfactualEventReadPortV1::read_bounded(ports, parent, range, PREFIX_READ_BOUNDS)
}

fn registry_stager<'r>(
    ports: &dyn CounterfactualHostPortsV1,
    registry: &'r mut PluginRegistry,
    plan: &CounterfactualPlanV1,
    fork: TimelineId,
) -> Result<RegistryBackedStagerV1<'r>, StepFailureV1> {
    let ancestry = fork_ancestry_over(ports, fork)?;
    let events = read_prefix(ports, plan)?;
    Ok(RegistryBackedStagerV1::new(
        registry,
        fork,
        ancestry,
        Seq::from_u64(plan.parent_cut_seq),
        events,
    ))
}

/// Resolve an admission whose commit outcome was unknown.
///
/// # Errors
/// Returns the step failure of the engine's recovery read.
pub fn resolve_pending(
    ports: &mut dyn CounterfactualHostPortsV1,
    pending: CounterfactualPendingCommitV1,
) -> Result<CounterfactualGenerationReceiptV1, StepFailureV1> {
    Ok(CounterfactualCoordinatorV1::new(ports).resolve_pending_commit(pending)?)
}

/// The host inputs of one member's run.
pub struct MemberExecutionV1<'a, A> {
    request: CounterfactualAdmissionRequestV1<'a>,
    authority: &'a A,
    bounds: DependencyGraphBoundsV1,
    result_id: [u8; 16],
    evaluator_identity_digest: [u8; 32],
}

impl<'a, A: CounterfactualInterventionAuthorityV1> MemberExecutionV1<'a, A> {
    /// Bind the admission request, the Intervention authority, the graph
    /// bounds and the identity of the `CFR1` result.
    ///
    /// The request's append authority is ignored: a member's Fork is always a
    /// Generic Fork.
    #[must_use]
    pub const fn new(
        request: CounterfactualAdmissionRequestV1<'a>,
        authority: &'a A,
        bounds: DependencyGraphBoundsV1,
        result_id: [u8; 16],
        evaluator_identity_digest: [u8; 32],
    ) -> Self {
        Self {
            request,
            authority,
            bounds,
            result_id,
            evaluator_identity_digest,
        }
    }

    const fn generic_request(&self) -> CounterfactualAdmissionRequestV1<'a> {
        CounterfactualAdmissionRequestV1 {
            fork_append_authority: CounterfactualForkAppendAuthorityV1::Generic,
            ..self.request
        }
    }

    /// Dry-run the first generation over the Fork's inherited prefix and
    /// derive the frontier and facts it will be admitted with.
    ///
    /// It writes nothing. The registry's consent gate decides which drafts
    /// the Drivers may stage.
    ///
    /// # Errors
    /// Returns the step failure of the first read, staging or derivation that
    /// fails, and `counterfactual-incomplete` when the derived frontier does
    /// not start at the Tick the dry run declared.
    pub fn declare(
        &self,
        ports: &dyn CounterfactualHostPortsV1,
        registry: &mut PluginRegistry,
    ) -> Result<DeclaredGenerationV1, StepFailureV1> {
        let none: Result<DeclaredGenerationV1, StepFailureV1> =
            Err(StepFailureV1::Terminal(INCOMPLETE));
        candidate_ticks(self.request.plan)
            .into_iter()
            .fold(none, |previous, tick| {
                previous.or_else(|_| self.attempt(ports, registry, tick))
            })
    }

    fn attempt(
        &self,
        ports: &dyn CounterfactualHostPortsV1,
        registry: &mut PluginRegistry,
        first_tick: u64,
    ) -> Result<DeclaredGenerationV1, StepFailureV1> {
        let plan = self.request.plan;
        let mut stager = registry_stager(ports, registry, plan, self.request.fork)?;
        let declared = declare_generation(
            &mut stager,
            ports,
            plan,
            first_generation(self.request.fork),
            (first_tick, plan.parent_cut_seq),
        )?;
        PrefixSeededFrontierSourceV1::from_declared(ReadView(ports), &declared, self.bounds)
            .map_err(StepFailureV1::from)
            .and_then(|mut source| self.derive(&mut source, first_tick))
    }

    fn derive(
        &self,
        source: &mut impl CounterfactualFrontierSourceV1,
        first_tick: u64,
    ) -> Result<DeclaredGenerationV1, StepFailureV1> {
        let request = &self.request;
        let derivation =
            source.derive_frontier(request.plan, request.frontier_id, request.provenance_digest)?;
        if derivation.frontier.global_frontier_tick == first_tick {
            Ok(DeclaredGenerationV1 {
                facts: self.facts(&derivation),
                derivation,
            })
        } else {
            Err(StepFailureV1::Terminal(INCOMPLETE))
        }
    }

    const fn facts(
        &self,
        derivation: &CounterfactualFrontierDerivationV1,
    ) -> CounterfactualFactsV1 {
        let request = &self.request;
        CounterfactualFactsV1 {
            plan_digest: Hash::from_bytes(request.plan.plan_digest),
            dependency_graph_digest: Hash::from_bytes(derivation.frontier.dependency_graph_digest),
            trust_epoch: request.plan.trust_policy.epoch,
            revocation_epoch: request.revocation_epoch,
            erasure_epoch: request.erasure_epoch,
        }
    }

    /// Publish the facts of the declared generation on the Fork.
    ///
    /// # Errors
    /// Returns the step failure of the store's refusal.
    pub fn publish(
        &self,
        ports: &mut dyn CounterfactualHostPortsV1,
        declared: &DeclaredGenerationV1,
    ) -> Result<(), StepFailureV1> {
        CounterfactualStorePortV1::publish_counterfactual_facts(
            &mut *ports,
            self.request.fork,
            declared.facts,
        )?;
        Ok(())
    }

    /// Admit the declared generation and commit its first Tick.
    ///
    /// # Errors
    /// Returns the step failure of the engine's admission error.
    pub fn admit(
        &self,
        ports: &mut dyn CounterfactualHostPortsV1,
        registry: &mut PluginRegistry,
        declared: &DeclaredGenerationV1,
    ) -> Result<CounterfactualGenerationReceiptV1, StepFailureV1> {
        let mut stager = registry_stager(&*ports, registry, self.request.plan, self.request.fork)?;
        let receipt = CounterfactualCoordinatorV1::new(ports).admit(
            &self.generic_request(),
            self.authority,
            &mut PrecomputedFrontierV1(declared.derivation.clone()),
            &mut stager,
            &mut GenericForksOnlyV1,
        )?;
        Ok(receipt)
    }

    /// Commit at most `tick_budget` more Ticks of an admitted generation.
    ///
    /// A sealed result that records a failed Tick is returned as that Tick's
    /// step failure.
    ///
    /// # Errors
    /// Returns the step failure of the engine's suffix error or failed Tick.
    pub fn suffix_step(
        &self,
        ports: &mut dyn CounterfactualHostPortsV1,
        registry: &mut PluginRegistry,
        receipt: CounterfactualGenerationReceiptV1,
        tick_budget: NonZeroU64,
    ) -> Result<CounterfactualSuffixStepV1, StepFailureV1> {
        let plan = self.request.plan;
        let mut stager = registry_stager(&*ports, registry, plan, self.request.fork)?;
        let request = CounterfactualSuffixRequestV1 {
            plan,
            receipt,
            fork_append_authority: CounterfactualForkAppendAuthorityV1::Generic,
            result_id: self.result_id,
            evaluator_identity_digest: self.evaluator_identity_digest,
        };
        let step = CounterfactualCoordinatorV1::new(ports).recompute_suffix_step(
            &request,
            tick_budget,
            &mut stager,
            &mut GenericForksOnlyV1,
        )?;
        sealed_without_failure(step)
    }
}

fn sealed_without_failure(
    step: CounterfactualSuffixStepV1,
) -> Result<CounterfactualSuffixStepV1, StepFailureV1> {
    match step {
        CounterfactualSuffixStepV1::Sealed(run) => run
            .failure
            .as_ref()
            .map(StepFailureV1::from)
            .map_or(Ok(CounterfactualSuffixStepV1::Sealed(run)), Err),
        paused @ CounterfactualSuffixStepV1::Paused(_) => Ok(paused),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
