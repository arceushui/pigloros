//! The run of one counterfactual Fork member, one guarded step per call.
//!
//! Publication ([`MemberExecutionV1::publish`]), admission
//! ([`MemberExecutionV1::admit`]), the bounded suffix steps
//! ([`MemberExecutionV1::suffix_step`]), [`resolve_pending`] and the check of
//! the recorded graph ([`MemberExecutionV1::verify_recorded_graph`]) each run
//! inside one lending of the erasure host's counterfactual store, so none holds
//! a fence, worker or claim record. The dry run of the first generation
//! ([`MemberExecutionV1::declare`]) only reads and writes nothing, so it takes
//! a port bounded by the three read traits of [`DeclarationReadPortsV1`]; its
//! helpers take only the traits they read. The recorded-graph check takes the
//! published digest from the Fork's persisted basis, so a resumed run needs no
//! new dry run. Each engine outcome maps to one [`StepFailureV1`]: `Retry`
//! always repeats the same step, `Restart` starts a new attempt from the
//! guarded read, and a pending commit known not to have landed restarts.
//!
//! The recorded-graph check reads at most a bounded number of rows in one
//! call, so it takes one call for each part of a large graph and keeps what it
//! read in a [`RecordedGraphProgressV1`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};

use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_conformance::counterfactual::result::{
    CounterfactualResultContractErrorV1, CounterfactualResultV1,
};
use pos_conformance::UnknownEdgePolicyV1;
use pos_core::{
    ConsentCapabilityToken, ConsentError, ConsentGate, CoreError, CounterfactualBasisV1,
    CounterfactualDependencyReadPortV1, CounterfactualFactsV1, CounterfactualGenerationReceiptV1,
    CounterfactualStoreErrorV1, CounterfactualStorePortV1, DependencyEdgeRecordV1,
    DependencyNodeRecordV1, DependencyPageRequestV1, DependencyPageV1, DependencyReadScopeV1,
    EntityId, Event, EventReadBounds, FactualPrefixReadPortV1, ForkGenerationV1, Hash,
    InvalidationConflictV1, Kind, Seq, SeqRange, TimelineId, MAX_FORK_EVENT_TYPE_BYTES_V1,
};
use pos_plugin_society::SocietyArea;
use pos_runtime::counterfactual::coordinator::{
    CounterfactualAdmissionErrorV1, CounterfactualAdmissionRequestV1, CounterfactualCoordinatorV1,
    CounterfactualDeclaringTickStagerV1, CounterfactualForkAppendAuthorityV1,
    CounterfactualFrontierDerivationV1, CounterfactualFrontierSourceV1,
    CounterfactualInterventionAuthorityV1, CounterfactualPendingCommitV1,
    CounterfactualStagedTickV1, CounterfactualTickFailureV1, CounterfactualTickInputsV1,
    GenericForksOnlyV1, InterventionValueRejectionV1,
};
use pos_runtime::counterfactual::declared_generation::declare_generation;
use pos_runtime::counterfactual::declared_observation::DeclaredObservationV1;
use pos_runtime::counterfactual::host_ports::{
    fork_ancestry_over, CounterfactualEventReadPortV1, CounterfactualHostPortsV1,
};
use pos_runtime::counterfactual::registry_stager::RegistryBackedStagerV1;
use pos_runtime::counterfactual::suffix::{
    CounterfactualSuffixErrorV1, CounterfactualSuffixFailureV1, CounterfactualSuffixKeptV1,
    CounterfactualSuffixRequestV1, CounterfactualSuffixResumeV1, CounterfactualSuffixRunV1,
    CounterfactualSuffixStepV1,
};
use pos_runtime::{CounterfactualInterventionValueReadPortV1, PluginRegistry};
use pos_time::counterfactual::dependency_graph::DependencyGraphBoundsV1;
use pos_time::counterfactual::frontier_source::{RecordedFrontierSourceV1, RecordedGraphScanV1};
use pos_time::counterfactual::prefix_seeded_source::PrefixSeededFrontierSourceV1;
use ulid::Ulid;

const PREFIX_EVENT_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const PREFIX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const PREFIX_EVENTS: usize = 10_000;
pub(super) const PREFIX_READ_BOUNDS: EventReadBounds = EventReadBounds::new_with_total_bytes(
    PREFIX_EVENT_PAYLOAD_BYTES,
    MAX_FORK_EVENT_TYPE_BYTES_V1,
    usize::MAX,
    PREFIX_EVENTS,
    PREFIX_TOTAL_BYTES,
);

/// The most rows one command of the recorded-graph check reads: a larger page
/// holds the store worker too long for the largest Fork.
const GRAPH_CHECK_ROWS: usize = 1_024;

/// The recorded-graph check of a sealed generation between two of its calls.
pub struct RecordedGraphProgressV1 {
    /// The most rows that one call reads.
    pub(super) step_rows: usize,
    /// The basis of the first call and the graph read since, while the check
    /// isn't finished.
    open: Option<(CounterfactualBasisV1, RecordedGraphScanV1)>,
}

impl RecordedGraphProgressV1 {
    /// Keep the scan of a check that hasn't finished.
    fn keep_unfinished(
        &mut self,
        checked: Result<bool, StepFailureV1>,
        basis: CounterfactualBasisV1,
        scan: RecordedGraphScanV1,
    ) {
        if checked != Ok(true) {
            self.open = Some((basis, scan));
        }
    }
}

/// Whether the recorded digest is the published one, which it must be.
fn published_digest(recorded: [u8; 32], published: Hash) -> Result<bool, StepFailureV1> {
    if Hash::from_bytes(recorded) == published {
        Ok(true)
    } else {
        Err(StepFailureV1::Terminal(INCOMPLETE))
    }
}

impl Default for RecordedGraphProgressV1 {
    fn default() -> Self {
        Self {
            step_rows: GRAPH_CHECK_ROWS,
            open: None,
        }
    }
}

/// The registry consent gate of one Fork run.
///
/// It refuses every draft once either claimed consent no longer stands. While
/// both stand it permits a draft about the acting entity, and a society area
/// signal about one of the other participants it lists. It checks no modality
/// and no expiry.
#[derive(Debug)]
pub struct ForkConsentGateV1 {
    standing: AtomicBool,
    actor: EntityId,
    others: BTreeSet<EntityId>,
}

impl ForkConsentGateV1 {
    /// Build a gate for drafts about `actor` and area signals about `others`,
    /// with both consents standing.
    #[must_use]
    pub fn new(actor: EntityId, others: impl IntoIterator<Item = EntityId>) -> Self {
        Self {
            standing: AtomicBool::new(true),
            actor,
            others: others.into_iter().collect(),
        }
    }

    /// Whether a draft of `event_type` about `subject` is permitted while both
    /// consents stand.
    fn permits(&self, subject: EntityId, event_type: &Kind) -> bool {
        let area_signal = SocietyArea::all()
            .iter()
            .any(|area| area.event_type() == event_type.as_str());
        subject == self.actor || (area_signal && self.others.contains(&subject))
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
        event_type: &Kind,
        _timeline_head: u64,
        _now_secs: u64,
    ) -> Result<(), ConsentError> {
        if !self.standing.load(Ordering::SeqCst) {
            Err(ConsentError::Revoked)
        } else if self.permits(subject, event_type) {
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
    /// Start a new attempt from the guarded read, up to the worker's retry
    /// bound, then end the member with `then`.
    ///
    /// The attempt is a new [`MemberExecutionV1`]: fresh epochs, a new dry run,
    /// publication and admission. [`resolve_pending`] answers it when the
    /// pending commit is known not to have landed.
    Restart {
        /// The answer after the last attempt.
        then: FailureAnswerV1,
    },
    /// Resolve the pending commit with [`resolve_pending`] again, up to the
    /// worker's retry bound, then end the member with `then`. Only this repeats
    /// the resolve, and the admission is never repeated while its outcome is
    /// unknown.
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
        // A moved graph digest means the dry run no longer describes the
        // store, so the member ends incomplete instead of restarting.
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
            CoreError::ErasureAccessFrozen => {
                Self::Terminal(FailureAnswerV1::code(FailureCodeV1::InputDeleted))
            }
            CoreError::ModeBindingStale => Self::StaleStop,
            CoreError::Storage(_)
            | CoreError::StorageOutcomeUnknown(_)
            | CoreError::ErasureContainmentUnavailable => Self::Retry {
                then: TEMPORARILY_UNAVAILABLE,
            },
            other => Self::Terminal(read_bound_answer(&other)),
        }
    }
}

const fn read_bound_answer(error: &CoreError) -> FailureAnswerV1 {
    if matches!(
        error,
        CoreError::PayloadTooLarge { .. }
            | CoreError::EventMetadataTooLarge { .. }
            | CoreError::ReadBytesTooLarge { .. }
            | CoreError::ReadTimeTooLarge { .. }
            | CoreError::ForkDepthTooLarge { .. }
    ) {
        INCOMPLETE
    } else {
        INTERNAL
    }
}

impl From<CounterfactualResultContractErrorV1> for StepFailureV1 {
    fn from(_: CounterfactualResultContractErrorV1) -> Self {
        Self::Terminal(INTERNAL)
    }
}

const fn profile_code(error: &CounterfactualAdmissionErrorV1) -> Option<FailureCodeV1> {
    match error {
        CounterfactualAdmissionErrorV1::IncompatibleExecutionProfile
        | CounterfactualAdmissionErrorV1::TrustPolicyMismatch
        | CounterfactualAdmissionErrorV1::PluginCompositionMismatch => {
            Some(FailureCodeV1::IncompatibleProfile)
        }
        CounterfactualAdmissionErrorV1::FrozenArtifactMissing
        | CounterfactualAdmissionErrorV1::InterventionValueRejected(
            InterventionValueRejectionV1::Missing,
        ) => Some(FailureCodeV1::ArtifactMissing),
        CounterfactualAdmissionErrorV1::FrozenArtifactDigestMismatch
        | CounterfactualAdmissionErrorV1::InterventionValueRejected(
            InterventionValueRejectionV1::DigestMismatch,
        ) => Some(FailureCodeV1::ArtifactUntrusted),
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
        | CounterfactualAdmissionErrorV1::InterventionValueRejected(
            InterventionValueRejectionV1::UnsupportedOperation
            | InterventionValueRejectionV1::OutOfBounds,
        )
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
            CounterfactualAdmissionErrorV1::InvalidationConflict(conflict) => Self::Restart {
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
            other => suffix_fault(other),
        }
    }
}

/// The disposition of a suffix error that carries no store or basis answer.
const fn suffix_fault(error: CounterfactualSuffixErrorV1) -> StepFailureV1 {
    match error {
        CounterfactualSuffixErrorV1::DeclaredObservationMismatch => {
            StepFailureV1::Terminal(FailureAnswerV1::code(FailureCodeV1::IncompatibleProfile))
        }
        CounterfactualSuffixErrorV1::TickOutcomeUnknown => StepFailureV1::Retry {
            then: TEMPORARILY_UNAVAILABLE,
        },
        _ => StepFailureV1::Terminal(INTERNAL),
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
            other => Self::Terminal(staging_failure_answer(other)),
        }
    }
}

/// The answer of a Tick that failed to stage: a rejected Intervention value
/// ends the member as it does on admission, any other failure incomplete.
fn staging_failure_answer(failure: &CounterfactualSuffixFailureV1) -> FailureAnswerV1 {
    match failure {
        CounterfactualSuffixFailureV1::InterventionValueRejected(rejection) => admission_answer(
            &CounterfactualAdmissionErrorV1::InterventionValueRejected(*rejection),
        ),
        _ => INCOMPLETE,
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

/// How one bounded suffix step ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SuffixProgressV1 {
    /// The Tick budget ran out before the horizon; no result is sealed.
    Paused(CounterfactualSuffixResumeV1),
    /// The suffix reached the horizon and sealed a `Completed` result.
    Completed(Box<CounterfactualSuffixRunV1>),
    /// A Tick failed and the step sealed a `Failed` result.
    Failed(Box<FailedSuffixV1>),
}

/// The sealed `Failed` result of a suffix, and how the member ends with it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FailedSuffixV1 {
    /// How the worker proceeds after the failed Tick.
    pub failure: StepFailureV1,
    /// The checkpoints and canonical `CFR1` bytes the call sealed.
    pub run: CounterfactualSuffixRunV1,
    /// The decoded `CFR1`, with its digest and last committed Tick.
    pub result: CounterfactualResultV1,
}

impl FailedSuffixV1 {
    fn seal(
        failure: StepFailureV1,
        run: CounterfactualSuffixRunV1,
    ) -> Result<Box<Self>, StepFailureV1> {
        let result = CounterfactualResultV1::from_canonical_cbor(&run.result)?;
        Ok(Box::new(Self {
            failure,
            run,
            result,
        }))
    }
}

/// The ports the dry run reads: Events, the factual prefix and dependency rows.
///
/// [`MemberExecutionV1::declare`] takes a port bounded by exactly these three
/// read traits.
pub trait DeclarationReadPortsV1:
    CounterfactualEventReadPortV1 + FactualPrefixReadPortV1 + CounterfactualDependencyReadPortV1
{
}

impl<T> DeclarationReadPortsV1 for T where
    T: CounterfactualEventReadPortV1
        + FactualPrefixReadPortV1
        + CounterfactualDependencyReadPortV1
        + ?Sized
{
}

/// Shows only the dependency read trait of the port it wraps.
struct ReadView<'a, P: ?Sized>(&'a P);

impl<P: CounterfactualDependencyReadPortV1 + ?Sized> CounterfactualDependencyReadPortV1
    for ReadView<'_, P>
{
    fn read_sealed_prefix(
        &self,
        timeline: pos_core::TimelineId,
        through_tick: u64,
        digests: &[pos_core::Hash],
    ) -> Result<Option<pos_core::SealedPrefixV1>, CounterfactualStoreErrorV1> {
        self.0.read_sealed_prefix(timeline, through_tick, digests)
    }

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

    fn count_dependency_edges(
        &self,
        scope: DependencyReadScopeV1,
    ) -> Result<u64, CounterfactualStoreErrorV1> {
        self.0.count_dependency_edges(scope)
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
        .fold(u64::MAX, u64::min);
    match plan.unknown_edge_policy {
        UnknownEdgePolicyV1::FullSuffixFromCut if plan.first_tick != earliest => {
            vec![earliest, plan.first_tick]
        }
        _ => vec![earliest],
    }
}

pub(super) fn read_prefix<P: CounterfactualEventReadPortV1 + ?Sized>(
    ports: &P,
    plan: &CounterfactualPlanV1,
    bounds: EventReadBounds,
) -> Result<Vec<Event>, StepFailureV1> {
    let parent = TimelineId::from_ulid(Ulid::from_bytes(plan.parent_timeline_id));
    let range = SeqRange::bounded(Seq::from_u64(1), Seq::from_u64(plan.parent_cut_seq));
    let events = CounterfactualEventReadPortV1::read_bounded(ports, parent, range, bounds)?;
    if usize::try_from(plan.parent_cut_seq) == Ok(events.len()) {
        Ok(events)
    } else {
        Err(StepFailureV1::Terminal(INCOMPLETE))
    }
}

fn first_declared<T>(
    ticks: &[u64],
    mut attempt: impl FnMut(u64) -> Result<Option<T>, StepFailureV1>,
) -> Result<T, StepFailureV1> {
    for &tick in ticks {
        if let Some(declared) = attempt(tick)? {
            return Ok(declared);
        }
    }
    Err(StepFailureV1::Terminal(INCOMPLETE))
}

fn registry_stager<'r, P: CounterfactualEventReadPortV1 + ?Sized>(
    ports: &P,
    registry: &'r mut PluginRegistry,
    plan: &CounterfactualPlanV1,
    fork: TimelineId,
) -> Result<RegistryBackedStagerV1<'r>, StepFailureV1> {
    let ancestry = fork_ancestry_over(ports, fork)?;
    let events = read_prefix(ports, plan, PREFIX_READ_BOUNDS)?;
    Ok(RegistryBackedStagerV1::new(
        registry,
        fork,
        ancestry,
        Seq::from_u64(plan.parent_cut_seq),
        events,
    ))
}

/// A stager that stages no further Tick once its run is abandoned.
struct AbandonableStagerV1<'r> {
    stager: RegistryBackedStagerV1<'r>,
    abandoned: &'r AtomicBool,
}

impl CounterfactualDeclaringTickStagerV1 for AbandonableStagerV1<'_> {
    fn stage_tick_with_dependencies(
        &mut self,
        inputs: &CounterfactualTickInputsV1<'_>,
    ) -> Result<CounterfactualStagedTickV1, CounterfactualTickFailureV1> {
        if self.abandoned.load(Ordering::SeqCst) {
            Err(CounterfactualTickFailureV1)
        } else {
            self.stager.stage_tick_with_dependencies(inputs)
        }
    }

    fn declared_observation(&self) -> DeclaredObservationV1 {
        self.stager.declared_observation()
    }
}

/// Resolve an admission whose commit outcome was unknown.
///
/// # Errors
/// Returns the step failure of the engine's recovery read; a commit known not
/// to have landed restarts the attempt.
pub fn resolve_pending(
    ports: &mut dyn CounterfactualHostPortsV1,
    pending: CounterfactualPendingCommitV1,
) -> Result<CounterfactualGenerationReceiptV1, StepFailureV1> {
    CounterfactualCoordinatorV1::new(ports)
        .resolve_pending_commit(pending)
        .map_err(|error| match error {
            CounterfactualAdmissionErrorV1::Store(CounterfactualStoreErrorV1::StorageFailure) => {
                StepFailureV1::Restart {
                    then: TEMPORARILY_UNAVAILABLE,
                }
            }
            other => StepFailureV1::from(other),
        })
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
    /// the Drivers may stage, and `values` resolves the bytes of the
    /// Interventions they declare a target for. Load `values` for this command;
    /// do not keep it across commands. No Tick is staged once `abandoned` is
    /// set, and the call then fails.
    ///
    /// # Errors
    /// Returns the step failure of the first read, staging or derivation that
    /// fails, and `counterfactual-incomplete` when no candidate Tick's derived
    /// frontier starts at the Tick that dry run declared. Only that mismatch
    /// moves on to the next candidate; every other failure ends the call.
    ///
    /// `registry` must already be restored over the parent prefix with
    /// `restore_driver_state`; otherwise a pass with a subscribing Driver is
    /// refused.
    pub fn declare<P: DeclarationReadPortsV1 + ?Sized>(
        &self,
        ports: &P,
        registry: &mut PluginRegistry,
        values: &dyn CounterfactualInterventionValueReadPortV1,
        abandoned: &AtomicBool,
    ) -> Result<DeclaredGenerationV1, StepFailureV1> {
        first_declared(&candidate_ticks(self.request.plan), |tick| {
            self.attempt(ports, (registry, values, abandoned), tick)
        })
    }

    fn attempt<P: DeclarationReadPortsV1 + ?Sized>(
        &self,
        ports: &P,
        (registry, values, abandoned): (
            &mut PluginRegistry,
            &dyn CounterfactualInterventionValueReadPortV1,
            &AtomicBool,
        ),
        first_tick: u64,
    ) -> Result<Option<DeclaredGenerationV1>, StepFailureV1> {
        let plan = self.request.plan;
        let stager = registry_stager(ports, registry, plan, self.request.fork)?;
        let mut stager = AbandonableStagerV1 { stager, abandoned };
        let declared = declare_generation(
            &mut stager,
            values,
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
    ) -> Result<Option<DeclaredGenerationV1>, StepFailureV1> {
        let request = &self.request;
        let derivation =
            source.derive_frontier(request.plan, request.frontier_id, request.provenance_digest)?;
        Ok(
            (derivation.frontier.global_frontier_tick == first_tick).then_some(
                DeclaredGenerationV1 {
                    facts: self.facts(&derivation),
                    derivation,
                },
            ),
        )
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
    /// `registry` must already be restored over the parent prefix with
    /// `restore_driver_state`; otherwise a pass with a subscribing Driver is
    /// refused.
    ///
    /// # Errors
    /// Returns the step failure of the engine's admission error.
    pub fn admit(
        &self,
        ports: &mut dyn CounterfactualHostPortsV1,
        registry: &mut PluginRegistry,
        declared: &DeclaredGenerationV1,
        values: &dyn CounterfactualInterventionValueReadPortV1,
    ) -> Result<CounterfactualGenerationReceiptV1, StepFailureV1> {
        let mut stager = registry_stager(&*ports, registry, self.request.plan, self.request.fork)?;
        let receipt = CounterfactualCoordinatorV1::new(ports).admit(
            &self.generic_request(),
            self.authority,
            &mut PrecomputedFrontierV1(declared.derivation.clone()),
            &mut stager,
            values,
            &mut GenericForksOnlyV1,
        )?;
        Ok(receipt)
    }

    /// Check that the generation's recorded dependency graph still has the
    /// digest the Fork's persisted basis published, once the suffix has sealed
    /// a `Completed` result.
    ///
    /// One call reads a part of the graph. Returns whether the whole graph was
    /// checked; until then the next call goes on from `progress`, also after a
    /// failed call.
    ///
    /// # Errors
    /// Returns the step failure of a store error of the basis read or the
    /// recorded read, and `counterfactual-incomplete` for any other error of
    /// the recorded read, when the recorded digest differs from the published
    /// one, or when the basis changed since the first call.
    pub fn verify_recorded_graph<
        P: CounterfactualStorePortV1 + CounterfactualDependencyReadPortV1 + ?Sized,
    >(
        &self,
        ports: &P,
        progress: &mut RecordedGraphProgressV1,
    ) -> Result<bool, StepFailureV1> {
        let (basis, mut scan) = self.open_check(ports, progress)?;
        let checked = self.checked_part(ports, &basis, &mut scan);
        progress.keep_unfinished(checked, basis, scan);
        checked
    }

    /// The basis and graph of the check that `progress` holds, else those of a
    /// new one.
    fn open_check<P: CounterfactualStorePortV1 + ?Sized>(
        &self,
        ports: &P,
        progress: &mut RecordedGraphProgressV1,
    ) -> Result<(CounterfactualBasisV1, RecordedGraphScanV1), StepFailureV1> {
        match progress.open.take() {
            Some(open) => Ok(open),
            None => Ok((
                self.current_basis(ports)?,
                RecordedGraphScanV1::new(progress.step_rows),
            )),
        }
    }

    /// Read the next part of the graph and, once it is whole, compare the
    /// basis with the one of the first part.
    fn checked_part<P: CounterfactualStorePortV1 + CounterfactualDependencyReadPortV1 + ?Sized>(
        &self,
        ports: &P,
        basis: &CounterfactualBasisV1,
        scan: &mut RecordedGraphScanV1,
    ) -> Result<bool, StepFailureV1> {
        let published = basis.facts.dependency_graph_digest;
        self.verify_digest(ports, published, scan).and_then(|done| {
            if done {
                self.unchanged_basis(ports, basis)?;
            }
            Ok(done)
        })
    }

    fn current_basis<P: CounterfactualStorePortV1 + ?Sized>(
        &self,
        ports: &P,
    ) -> Result<CounterfactualBasisV1, StepFailureV1> {
        Ok(CounterfactualStorePortV1::current_counterfactual_basis(
            ports,
            self.request.fork,
        )?)
    }

    /// The Fork's head, generation and published digest are still those of
    /// `first`.
    fn unchanged_basis<P: CounterfactualStorePortV1 + ?Sized>(
        &self,
        ports: &P,
        first: &CounterfactualBasisV1,
    ) -> Result<(), StepFailureV1> {
        let last = self.current_basis(ports)?;
        let same = last.fork_logical_head == first.fork_logical_head
            && last.generation == first.generation
            && last.facts.dependency_graph_digest == first.facts.dependency_graph_digest;
        same.then_some(())
            .ok_or(StepFailureV1::Terminal(INCOMPLETE))
    }

    fn verify_digest<P: CounterfactualDependencyReadPortV1 + ?Sized>(
        &self,
        ports: &P,
        published: Hash,
        scan: &mut RecordedGraphScanV1,
    ) -> Result<bool, StepFailureV1> {
        let recorded = RecordedFrontierSourceV1::new(
            ReadView(ports),
            first_generation(self.request.fork),
            self.bounds,
        )
        .scan_recorded_graph(self.request.plan, scan)
        .map_err(|error| recorded_read_failure(&error))?;
        recorded.map_or(Ok(false), |digest| published_digest(digest, published))
    }

    /// Commit at most `tick_budget` more Ticks of an admitted generation.
    ///
    /// A sealed result that records a failed Tick is returned as
    /// [`SuffixProgressV1::Failed`], with that Tick's step failure and the
    /// sealed result.
    ///
    /// The step goes on from what `kept` holds, when it was built for this
    /// receipt, Fork head and epochs, and leaves there what the next step
    /// needs.
    ///
    /// `registry` must already be restored over the parent prefix with
    /// `restore_driver_state`; otherwise a pass with a subscribing Driver is
    /// refused.
    ///
    /// # Errors
    /// Returns the step failure of the engine's suffix error, or an internal
    /// failure when the sealed result cannot be decoded.
    pub fn suffix_step(
        &self,
        ports: &mut dyn CounterfactualHostPortsV1,
        registry: &mut PluginRegistry,
        receipt: CounterfactualGenerationReceiptV1,
        tick_budget: NonZeroU64,
        values: &dyn CounterfactualInterventionValueReadPortV1,
        kept: &mut CounterfactualSuffixKeptV1,
    ) -> Result<SuffixProgressV1, StepFailureV1> {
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
            values,
            &mut GenericForksOnlyV1,
            kept,
        )?;
        suffix_progress(step)
    }
}

fn recorded_read_failure(error: &CounterfactualAdmissionErrorV1) -> StepFailureV1 {
    match error {
        CounterfactualAdmissionErrorV1::Store(store) => StepFailureV1::from(*store),
        _ => StepFailureV1::Terminal(INCOMPLETE),
    }
}

fn suffix_progress(step: CounterfactualSuffixStepV1) -> Result<SuffixProgressV1, StepFailureV1> {
    match step {
        CounterfactualSuffixStepV1::Sealed(run) => {
            match run.failure.as_ref().map(StepFailureV1::from) {
                Some(failure) => FailedSuffixV1::seal(failure, run).map(SuffixProgressV1::Failed),
                None => Ok(SuffixProgressV1::Completed(Box::new(run))),
            }
        }
        CounterfactualSuffixStepV1::Paused(resume) => Ok(SuffixProgressV1::Paused(resume)),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
