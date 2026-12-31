//! A second-order cascade across the three society areas in a counterfactual
//! Fork.
//!
//! The factual history runs the area Drivers with no Intervention. A Fork cut
//! from it is recomputed with an Intervention on area A: area B reacts to
//! area A one Tick later, and area C to area B one Tick after that, each from
//! the provisional Events of the earlier Ticks of the same generation. Area A
//! emits the assigned value, whose bytes the host's value port resolves by the
//! digest the plan binds. A value set on area B or C later in the run replaces
//! that area's reaction from then on.
//!
//! The evidence read of a Fork cut before any factual Tick is checked here
//! too, and over `SQLite` on the largest such Fork; with
//! `PIGLOROS_MEASURE_EVIDENCE` set, that test also prints how long it took.
//!
//! The same sealed plans also run in the Air-Gapped test shape of
//! `scripts/air-gapped-namespace.sh`: the test binary re-executes itself in a
//! network namespace and must reach the digests the Local run reached.

#![cfg(target_os = "linux")]

use std::error::Error;
use std::fs;
use std::io::Write as _;
use std::net::{SocketAddr, TcpStream};
use std::num::{NonZeroU64, NonZeroU8};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pos_conformance::counterfactual::plan::{
    CounterfactualPlanContractErrorV1, CounterfactualPlanV1, FrozenArtifactDescriptorV1,
    PlanExecutionProfileRefV1, PlanTrustPolicyRefV1,
};
use pos_conformance::counterfactual::result::CounterfactualResultV1;
use pos_conformance::counterfactual::{InterventionContractErrorV1, InterventionV1};
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, ExecutionProfileV1,
    TrustPolicySnapshotV1, UnknownEdgePolicyV1,
};
use pos_core::{
    counterfactual_dependency::encode_row_values_v1, factual_artifact_digest,
    factual_event_schema_id, factual_output_content_digest, fork_ancestry, AppendDedupKey,
    AppendDedupScope, AppendIdentity, ArtifactClaimInputV1, ArtifactDataClassV1,
    ArtifactOptionalityV1, ArtifactStateV1, ArtifactTransitionRuleV1, AuthorityTrustRootSealV1,
    CanonicalBytes, CounterfactualDependencyReadPortV1, CounterfactualDependencyRecordingPortV1,
    CounterfactualFactsV1, CounterfactualStoreErrorV1, CounterfactualStorePortV1,
    DependencyEdgeRecordV1, DependencyNodeRecordV1, DependencyPageRequestV1, DependencyPageV1,
    DependencyReadScopeV1, EntityId, ErasureArtifactClassV1, ErasureContainmentGateV1,
    ErasureReferenceV1, ErasureReplayClaimV1, Event, EventDraft, EventStore, FactualHeadV1,
    FactualNodeKeyV1, FactualPrefixReadPortV1, ForkGenerationV1, Hash, Kind, PipelineAttemptIdV1,
    PipelineEvidenceRefV1, PipelineSecurityRevisionsV1, RegisteredArtifactV1,
    ReplayClaimEvaluationV1, ReplayClaimEvaluatorV1, Seq, SeqRange, TimelineId, TimelineMeta,
    FACTUAL_STEP_SCHEMA_ID_V1, MAX_DEPENDENCY_PAGE_ROWS_V1,
};
use pos_experiment::society_scenario::{
    society_intervention_v1, society_plan_v1, SocietyForkPointV1, SocietyInterventionValuesV1,
    SocietyPlanVariantV1, SocietyScenarioV1, SOCIETY_COMPOSITION_DIGEST_V1, SOCIETY_ROOM_DIGEST_V1,
    SOCIETY_ROOM_ID_V1,
};
use pos_plugin_society::{
    decode_signal, SocietyArea, AREA_A_INTERVENTION_FIELD, AREA_A_INTERVENTION_SCHEMA_ID,
    AREA_B_REACTION_VALUE, AREA_C_REACTION_VALUE,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualAdmissionErrorV1, CounterfactualAdmissionRequestV1, CounterfactualCoordinatorV1,
    CounterfactualForkAppendAuthorityV1, CounterfactualFrontierDerivationV1,
    CounterfactualFrontierSourceV1, CounterfactualFrozenArtifactsV1, CounterfactualHostPreflightV1,
    CounterfactualInterventionAuthorityV1, FrozenArtifactAvailabilityV1, GenericForksOnlyV1,
    InterventionDecisionV1,
};
use pos_runtime::counterfactual::declared_generation::declare_generation;
use pos_runtime::counterfactual::evidence::{
    EvidenceChangeV1, EvidenceInputV1, ForkEvidenceHostV1, ForkEvidenceReadV1, ForkEvidenceV1,
    MAX_EVIDENCE_DECLARED_INPUTS_V1,
};
use pos_runtime::counterfactual::intervention_value::intervention_value_cbor_v1;
use pos_runtime::counterfactual::registry_stager::RegistryBackedStagerV1;
use pos_runtime::counterfactual::request_plan::{
    intervention_value_digest_of_bytes_v1, intervention_value_digest_v1,
};
use pos_runtime::counterfactual::suffix::{
    CounterfactualSuffixRequestV1, CounterfactualSuffixRunV1,
};
use pos_runtime::{
    CounterfactualInterventionValueReadPortV1, LocalScheduledAdmissionHostV1, PluginRegistry,
    ScheduledAdmissionStoreV1, ScheduledPassAdmissionV1, TimelineHistorySegment,
};
use pos_store::memory::MemoryStore;
use pos_store::sqlite::SqliteStore;
use pos_store::ClassifiedCounterfactualStorePortV1;
use pos_time::counterfactual::dependency_graph::{
    DependencyGraphBoundsV1, DependencyGraphNodeV1, ValidatedDependencyGraphV1,
};
use pos_time::counterfactual::frontier::dependency_graph_digest_v1;
use pos_time::counterfactual::frontier_source::RecordedFrontierSourceV1;
use pos_time::counterfactual::prefix_seeded_source::PrefixSeededFrontierSourceV1;
use ulid::Ulid;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const BOUNDS: DependencyGraphBoundsV1 = DependencyGraphBoundsV1 {
    max_nodes: 5_000,
    max_edges: 5_000,
};
const REVOCATION_EPOCH: u64 = 7;
const ERASURE_EPOCH: u64 = 8;
const FRONTIER_ID: [u8; 16] = [0x81; 16];
const INVALIDATION_ID: [u8; 16] = [0x91; 16];
const PROVENANCE: [u8; 32] = [0x82; 32];
const RESULT_ID: [u8; 16] = [0xa1; 16];
const EVALUATOR: [u8; 32] = [0xa2; 32];
/// Factual Ticks before the cut.
const CUT_PASSES: usize = 2;
/// Recomputation Ticks, and factual Ticks after the cut.
const TICKS: usize = 4;
const FIRST_ID: NonZeroU8 = NonZeroU8::MIN;
const SECOND_ID: NonZeroU8 = NonZeroU8::MIN.saturating_add(1);

/// The signal values of areas A, B and C in one Tick.
type TickValues = [f64; 3];

/// What one Fork makes authoritative: its `RCP1` chain, suffix digest and
/// recorded dependency-graph digest.
type Authoritative = (Vec<Vec<u8>>, [u8; 32], [u8; 32]);

/// The exchange directory, set only for the re-executed Air-Gapped child.
const EXCHANGE: &str = "PIGLOROS_AIR_GAPPED_TEST_EXCHANGE";
const AIR_GAPPED_TEST: &str = "local_and_air_gapped_hosts_reach_identical_digests";
const PLANS_FILE: &str = "sealed-plans.json";
const DIGESTS_FILE: &str = "air-gapped-digests.json";
/// The Linux `ENETUNREACH` error number.
const NETWORK_UNREACHABLE: i32 = 101;

trait Backend:
    ScheduledAdmissionStoreV1
    + CounterfactualStorePortV1
    + CounterfactualDependencyRecordingPortV1
    + ClassifiedCounterfactualStorePortV1
    + CounterfactualDependencyReadPortV1
    + FactualPrefixReadPortV1
    + Sized
{
    fn open(gate: &Arc<ErasureContainmentGateV1>) -> TestResult<Self>;
}

impl Backend for MemoryStore {
    fn open(gate: &Arc<ErasureContainmentGateV1>) -> TestResult<Self> {
        let mut store = Self::new();
        store.bind_erasure_gate(Arc::clone(gate))?;
        Ok(store)
    }
}

impl Backend for SqliteStore {
    fn open(gate: &Arc<ErasureContainmentGateV1>) -> TestResult<Self> {
        let mut store = Self::open_in_memory()?;
        store.bind_erasure_gate(Arc::clone(gate))?;
        Ok(store)
    }
}

/// Shows only the dependency read trait of the store it wraps.
struct ReadView<'a, B>(&'a B);

impl<B: CounterfactualDependencyReadPortV1> CounterfactualDependencyReadPortV1 for ReadView<'_, B> {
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

struct Precomputed(CounterfactualFrontierDerivationV1);

impl CounterfactualFrontierSourceV1 for Precomputed {
    fn derive_frontier(
        &mut self,
        _: &CounterfactualPlanV1,
        _: [u8; 16],
        _: [u8; 32],
    ) -> Result<CounterfactualFrontierDerivationV1, CounterfactualAdmissionErrorV1> {
        Ok(self.0.clone())
    }
}

struct AllPresent;

impl CounterfactualFrozenArtifactsV1 for AllPresent {
    fn availability(&self, _: &FrozenArtifactDescriptorV1) -> FrozenArtifactAvailabilityV1 {
        FrozenArtifactAvailabilityV1::Present
    }
}

struct Authority;

impl CounterfactualInterventionAuthorityV1 for Authority {
    fn decide(&self, _: &InterventionV1) -> InterventionDecisionV1 {
        InterventionDecisionV1::Authorized
    }
}

const fn root_id() -> TimelineId {
    TimelineId::from_ulid(Ulid(0x6100))
}

const fn fork_id() -> TimelineId {
    TimelineId::from_ulid(Ulid(0x6200))
}

fn entity() -> EntityId {
    EntityId::from_ulid(Ulid::from(9_u128))
}

/// Step the area Drivers over the history and return the head they observed.
fn step_head<B: Backend>(store: &B, registry: &mut PluginRegistry) -> TestResult<Seq> {
    let events = store.read(root_id(), SeqRange::all())?;
    let ancestry = fork_ancestry(store, root_id())?;
    let head = store.logical_head(root_id())?;
    registry.step_all_anchored_with_events(root_id(), &ancestry, head, &events)?;
    Ok(head)
}

/// The admission of the pass over `head`, with identities fixed by the head.
///
/// Node provenance binds the attempt identity, so hosts that hold the same
/// factual history must admit it under the same identities.
fn admission(
    head: Seq,
    security_revisions: PipelineSecurityRevisionsV1,
    authority_grant: Hash,
) -> TestResult<ScheduledPassAdmissionV1> {
    let pass = u8::try_from(head.as_u64())?;
    Ok(ScheduledPassAdmissionV1 {
        attempt_id: PipelineAttemptIdV1::try_new([pass; 16])?,
        idempotency: AppendIdentity::new(
            AppendDedupKey::from_keyed_hash([pass; 32]),
            AppendDedupScope::from_keyed_hash([1; 32]),
        ),
        provider_validation: PipelineEvidenceRefV1::try_new(Hash::from_bytes([pass; 32]))?,
        security_revisions,
        authority_grant,
        commit_head: head,
        commit_now_secs: 0,
    })
}

/// Run one factual Tick of the area Drivers and admit it.
fn run_pass<B: Backend>(store: &mut B, registry: &mut PluginRegistry) -> TestResult<FactualHeadV1> {
    let host =
        LocalScheduledAdmissionHostV1::shared(&AuthorityTrustRootSealV1::for_composition_root())?;
    let revisions = host.observe(registry, store, root_id())?;
    let head = step_head(store, registry)?;
    let admission = admission(head, revisions, host.authority_grant())?;
    registry.admit_scheduled_pass(store, &admission)?;
    store
        .last_committed_factual_tick(root_id())
        .map_err(Into::into)
}

/// The factual history: [`CUT_PASSES`] Ticks to the cut and [`TICKS`] after.
struct History<B> {
    store: B,
    gate: Arc<ErasureContainmentGateV1>,
    cut: FactualHeadV1,
}

/// A root Timeline holding one input Event.
fn seeded_store<B: Backend>(gate: &Arc<ErasureContainmentGateV1>) -> TestResult<B> {
    let mut store = B::open(gate)?;
    seed_root(&mut store)?;
    Ok(store)
}

fn seed_root<B: Backend>(store: &mut B) -> TestResult {
    store.create_timeline_with_meta(TimelineMeta {
        id: root_id(),
        ..TimelineMeta::root("factual")
    })?;
    let input = EventDraft::new(
        entity(),
        Kind::new("agent.society.input"),
        CanonicalBytes::from_static(b"input"),
    );
    store.append(root_id(), &[input])?;
    Ok(())
}

fn scenario() -> SocietyScenarioV1 {
    SocietyScenarioV1::new(entity())
}

fn factual_history<B: Backend>(scenario: &SocietyScenarioV1) -> TestResult<History<B>> {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let mut store = seeded_store::<B>(&gate)?;
    let mut factual = scenario.registry(Arc::<ErasureContainmentGateV1>::clone(&gate))?;
    let cut = run_passes(&mut store, &mut factual, CUT_PASSES)?;
    run_passes(&mut store, &mut factual, TICKS)?;
    Ok(History { store, gate, cut })
}

fn run_passes<B: Backend>(
    store: &mut B,
    registry: &mut PluginRegistry,
    passes: usize,
) -> TestResult<FactualHeadV1> {
    let mut head = store.last_committed_factual_tick(root_id())?;
    for _ in 0..passes {
        head = run_pass(store, registry)?;
    }
    Ok(head)
}

fn exact_evaluation() -> TestResult<ReplayClaimEvaluationV1> {
    let claim = ErasureReplayClaimV1::Exact;
    Ok(ReplayClaimEvaluatorV1::evaluate(
        claim,
        &[ArtifactClaimInputV1 {
            registration: RegisteredArtifactV1::new(
                ErasureArtifactClassV1::Export,
                ErasureReferenceV1::from_digest([201; 32]),
                ArtifactDataClassV1::StructuralAuditMetadata,
                None,
                ErasureReferenceV1::from_digest([202; 32]),
                ArtifactOptionalityV1::Required,
                ArtifactTransitionRuleV1::PreserveExact,
            ),
            current_claim: claim,
            state: ArtifactStateV1::Retained,
        }],
    )?)
}

/// The plan and the host records it binds.
struct Host {
    plan: CounterfactualPlanV1,
    profile: ExecutionProfileV1,
    snapshot: TrustPolicySnapshotV1,
    claim: ReplayClaimEvaluationV1,
    values: SocietyInterventionValuesV1,
}

fn execution_profile() -> TestResult<ExecutionProfileV1> {
    let bytes = draft_execution_profile_bytes_v1("deterministic-local-v1")?;
    Ok(ExecutionProfileV1::from_canonical_cbor(&bytes)?)
}

fn trust_snapshot() -> TestResult<TrustPolicySnapshotV1> {
    let bytes = draft_trust_policy_snapshot_bytes_v1()?;
    Ok(TrustPolicySnapshotV1::from_canonical_cbor(&bytes)?)
}

fn fork_point(cut: FactualHeadV1) -> TestResult<SocietyForkPointV1> {
    let ticks = NonZeroU64::new(u64::try_from(TICKS)?).ok_or("no Ticks")?;
    Ok(SocietyForkPointV1 {
        parent: root_id(),
        cut,
        parent_cut_digest: [4; 32],
        ticks,
        execution_profile: PlanExecutionProfileRefV1::from_execution_profile_v1(
            &execution_profile()?,
        )?,
        trust_policy: PlanTrustPolicyRefV1::from_trust_policy_snapshot_v1(&trust_snapshot()?)?,
    })
}

fn host(cut: FactualHeadV1, variant: SocietyPlanVariantV1) -> TestResult<Host> {
    host_for(variant.plan(&fork_point(cut)?)?)
}

/// The host records around an already sealed plan.
fn host_for(plan: CounterfactualPlanV1) -> TestResult<Host> {
    let profile = execution_profile()?;
    let snapshot = trust_snapshot()?;
    Ok(Host {
        plan,
        profile,
        snapshot,
        claim: exact_evaluation()?,
        values: SocietyInterventionValuesV1::of_variants(),
    })
}

const fn generation() -> ForkGenerationV1 {
    ForkGenerationV1 {
        fork: fork_id(),
        generation: 1,
    }
}

/// A Fork cut from the history, with its registry restored at the cut.
struct Fork<B> {
    history: History<B>,
    registry: PluginRegistry,
    prefix: Vec<Event>,
}

/// A registry restored over the history through the cut, with that prefix.
fn restored<B: Backend>(
    history: &History<B>,
    scenario: &SocietyScenarioV1,
) -> TestResult<(PluginRegistry, Vec<Event>)> {
    let through = history.cut.last_seq;
    let range = SeqRange::bounded(Seq::from_u64(1), through);
    let prefix = history.store.read(root_id(), range)?;
    let mut registry = scenario.registry(Arc::<ErasureContainmentGateV1>::clone(&history.gate))?;
    let segment = TimelineHistorySegment::new(root_id(), through);
    registry.restore_driver_state(&[segment], &prefix)?;
    Ok((registry, prefix))
}

fn fork<B: Backend>(scenario: &SocietyScenarioV1) -> TestResult<Fork<B>> {
    let mut history = factual_history::<B>(scenario)?;
    let (registry, prefix) = restored(&history, scenario)?;
    let through = history.cut.last_seq;
    history.store.create_timeline_with_meta(TimelineMeta {
        id: fork_id(),
        ..TimelineMeta::forked_from(root_id(), through, "counterfactual")
    })?;
    Ok(Fork {
        history,
        registry,
        prefix,
    })
}

/// What one recomputed Fork left.
#[derive(Debug, PartialEq)]
struct Recomputed {
    values: Vec<TickValues>,
    run: CounterfactualSuffixRunV1,
    published_graph: [u8; 32],
    recorded_graph: [u8; 32],
    observation: Hash,
}

/// Derive the frontier from a dry run, publish the facts, admit, recompute
/// the suffix and read back the recorded graph.
fn recompute<B: Backend>(
    fork: &mut Fork<B>,
    host: &Host,
) -> TestResult<(Recomputed, ValidatedDependencyGraphV1)> {
    let History { store, cut, .. } = &mut fork.history;
    let mut stager = RegistryBackedStagerV1::new(
        &mut fork.registry,
        fork_id(),
        fork_ancestry(&*store, fork_id())?,
        cut.last_seq,
        fork.prefix.clone(),
    );
    let derivation = published(&mut stager, &host.values, store, &host.plan)?;
    let admitted = admit_and_recompute(store, host, &mut stager, derivation)?;
    read_back(&*store, &host.plan, cut.last_seq, admitted)
}

/// The sealed result of one admitted and recomputed generation.
struct Admitted {
    run: CounterfactualSuffixRunV1,
    published_graph: [u8; 32],
    observation: Hash,
}

fn admit_and_recompute<B: Backend>(
    store: &mut B,
    host: &Host,
    stager: &mut RegistryBackedStagerV1<'_>,
    derivation: CounterfactualFrontierDerivationV1,
) -> TestResult<Admitted> {
    let published_graph = derivation.frontier.dependency_graph_digest;
    let mut coordinator = CounterfactualCoordinatorV1::new(store);
    let receipt = coordinator.admit(
        &admission_request(host),
        &Authority,
        &mut Precomputed(derivation),
        stager,
        &host.values,
        &mut GenericForksOnlyV1,
    )?;
    let request = CounterfactualSuffixRequestV1 {
        plan: &host.plan,
        receipt,
        fork_append_authority: CounterfactualForkAppendAuthorityV1::Generic,
        result_id: RESULT_ID,
        evaluator_identity_digest: EVALUATOR,
    };
    Ok(Admitted {
        run: coordinator.recompute_suffix(
            &request,
            stager,
            &host.values,
            &mut GenericForksOnlyV1,
        )?,
        published_graph,
        observation: receipt.declared_observation_digest(),
    })
}

fn read_back<B: Backend>(
    store: &B,
    plan: &CounterfactualPlanV1,
    cut: Seq,
    admitted: Admitted,
) -> TestResult<(Recomputed, ValidatedDependencyGraphV1)> {
    let graph = recorded_graph(store, plan)?;
    let recomputed = Recomputed {
        values: tick_values(store, fork_id(), cut)?,
        run: admitted.run,
        published_graph: admitted.published_graph,
        recorded_graph: dependency_graph_digest_v1(&graph),
        observation: admitted.observation,
    };
    Ok((recomputed, graph))
}

/// The frontier the dry run derives, with its facts published on the Fork.
fn published<B: Backend>(
    stager: &mut RegistryBackedStagerV1<'_>,
    values: &SocietyInterventionValuesV1,
    store: &mut B,
    plan: &CounterfactualPlanV1,
) -> TestResult<CounterfactualFrontierDerivationV1> {
    let derivation = dry_run(stager, values, &*store, plan)?;
    publish(store, plan, &derivation)?;
    Ok(derivation)
}

fn dry_run<B: Backend>(
    stager: &mut RegistryBackedStagerV1<'_>,
    values: &SocietyInterventionValuesV1,
    store: &B,
    plan: &CounterfactualPlanV1,
) -> TestResult<CounterfactualFrontierDerivationV1> {
    let declared = declare_generation(
        stager,
        values,
        store,
        plan,
        generation(),
        (plan.first_tick, plan.parent_cut_seq),
    )?;
    let mut source =
        PrefixSeededFrontierSourceV1::from_declared(ReadView(store), &declared, BOUNDS)?;
    Ok(source.derive_frontier(plan, FRONTIER_ID, PROVENANCE)?)
}

fn publish<B: Backend>(
    store: &mut B,
    plan: &CounterfactualPlanV1,
    derivation: &CounterfactualFrontierDerivationV1,
) -> TestResult {
    let facts = CounterfactualFactsV1 {
        plan_digest: Hash::from_bytes(plan.plan_digest),
        dependency_graph_digest: Hash::from_bytes(derivation.frontier.dependency_graph_digest),
        trust_epoch: plan.trust_policy.epoch,
        revocation_epoch: REVOCATION_EPOCH,
        erasure_epoch: ERASURE_EPOCH,
    };
    store.publish_counterfactual_facts(fork_id(), facts)?;
    Ok(())
}

fn admission_request(host: &Host) -> CounterfactualAdmissionRequestV1<'_> {
    CounterfactualAdmissionRequestV1 {
        plan: &host.plan,
        fork: fork_id(),
        fork_append_authority: CounterfactualForkAppendAuthorityV1::Generic,
        execution_profile: &host.profile,
        trust_policy: &host.snapshot,
        preflight: CounterfactualHostPreflightV1 {
            room_id: SOCIETY_ROOM_ID_V1,
            room_digest: SOCIETY_ROOM_DIGEST_V1,
            plugin_composition_digest: SOCIETY_COMPOSITION_DIGEST_V1,
            frozen_artifacts: &AllPresent,
            replay_claim: &host.claim,
        },
        revocation_epoch: REVOCATION_EPOCH,
        erasure_epoch: ERASURE_EPOCH,
        frontier_id: FRONTIER_ID,
        invalidation_id: INVALIDATION_ID,
        provenance_digest: PROVENANCE,
        invalid_checkpoint_digests: &[],
        invalid_projection_digests: &[],
    }
}

fn recorded_graph<B: Backend>(
    store: &B,
    plan: &CounterfactualPlanV1,
) -> TestResult<ValidatedDependencyGraphV1> {
    let source = RecordedFrontierSourceV1::new(ReadView(store), generation(), BOUNDS);
    Ok(source.recorded_graph(plan)?)
}

/// The area signal values after `cut`, one row per Tick.
fn tick_values<B: EventStore>(
    store: &B,
    timeline: TimelineId,
    cut: Seq,
) -> TestResult<Vec<TickValues>> {
    let range = SeqRange::from_seq(Seq::from_u64(cut.as_u64() + 1));
    let values = store
        .read(timeline, range)?
        .iter()
        .filter(|event| event.event_type.as_str().starts_with("society.signal."))
        .map(|event| decode_signal(event.payload.as_slice()).map(|signal| signal.value))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(values
        .chunks_exact(3)
        .map(|tick| [tick[0], tick[1], tick[2]])
        .collect())
}

/// The values a Fork with area A at `a` must reach: B follows A one Tick
/// later and C follows B one Tick after that.
fn cascade(a: f64) -> Vec<TickValues> {
    let b = AREA_B_REACTION_VALUE * a;
    let c = AREA_C_REACTION_VALUE * b;
    vec![[a, 0.0, 0.0], [a, b, 0.0], [a, b, c], [a, b, c]]
}

/// The output node of the area at `position` in `tick`.
fn output_node<'a>(
    graph: &'a ValidatedDependencyGraphV1,
    registry: &PluginRegistry,
    (tick, position): (u64, usize),
) -> TestResult<&'a DependencyGraphNodeV1> {
    let owners = registry.factual_owner_ids();
    let owner = owners.get(position).ok_or("no owner")?.1.as_str();
    graph
        .nodes()
        .iter()
        .find(|node| {
            let at = &node.node;
            (at.tick, at.owner_id.as_str(), at.output_ordinal) == (tick, owner, 1)
        })
        .ok_or_else(|| "the output is not recorded".into())
}

/// C's output names B's of the Tick before, which names A's of the Tick
/// before that.
fn assert_cascade_edges(
    graph: &ValidatedDependencyGraphV1,
    registry: &PluginRegistry,
    first_tick: u64,
) -> TestResult {
    let a = output_node(graph, registry, (first_tick, 0))?;
    let b = output_node(graph, registry, (first_tick + 1, 1))?;
    let c = output_node(graph, registry, (first_tick + 2, 2))?;
    assert!(b.input_digests.contains(&a.node.artifact_digest));
    assert!(c.input_digests.contains(&b.node.artifact_digest));
    Ok(())
}

/// Area A's signal value in a Fork of the variant.
const fn area_a_value(variant: SocietyPlanVariantV1) -> f64 {
    match variant {
        SocietyPlanVariantV1::Ordinary => 0.25,
        SocietyPlanVariantV1::Adversarial => -0.75,
    }
}

fn run_variant<B: Backend>(
    scenario: &SocietyScenarioV1,
    variant: SocietyPlanVariantV1,
) -> TestResult<Recomputed> {
    let mut fork = fork::<B>(scenario)?;
    let host = host(fork.history.cut, variant)?;
    let (recomputed, graph) = recompute(&mut fork, &host)?;
    assert_eq!(recomputed.run.failure, None);
    assert_eq!(recomputed.values, cascade(area_a_value(variant)));
    assert_eq!(recomputed.recorded_graph, recomputed.published_graph);
    assert_cascade_edges(&graph, &fork.registry, host.plan.first_tick)?;
    Ok(recomputed)
}

fn the_cascade_differs_between_the_factual_and_both_forks<B: Backend>() -> TestResult {
    let scenario = scenario();
    let history = factual_history::<B>(&scenario)?;
    let factual = tick_values(&history.store, root_id(), history.cut.last_seq)?;
    assert_eq!(factual, vec![[0.0; 3]; TICKS]);
    let ordinary = run_variant::<B>(&scenario, SocietyPlanVariantV1::Ordinary)?;
    let adversarial = run_variant::<B>(&scenario, SocietyPlanVariantV1::Adversarial)?;
    assert_ne!(ordinary.values, factual);
    assert_ne!(adversarial.values, factual);
    assert_ne!(ordinary.values, adversarial.values);
    assert_eq!(ordinary.observation, adversarial.observation);
    Ok(())
}

#[test]
fn memory_cascades_across_the_three_areas() -> TestResult {
    the_cascade_differs_between_the_factual_and_both_forks::<MemoryStore>()
}

#[test]
fn sqlite_cascades_across_the_three_areas() -> TestResult {
    the_cascade_differs_between_the_factual_and_both_forks::<SqliteStore>()
}

#[test]
fn the_variants_plans_differ_only_in_the_intervention_value() -> TestResult {
    let cut = FactualHeadV1 {
        tick: 2,
        last_seq: Seq::from_u64(7),
    };
    let ordinary = host(cut, SocietyPlanVariantV1::Ordinary)?.plan;
    let mut adversarial = host(cut, SocietyPlanVariantV1::Adversarial)?.plan;
    assert_ne!(adversarial, ordinary);
    adversarial.interventions[0].value_digest = ordinary.interventions[0].value_digest;
    adversarial.plan_digest = ordinary.plan_digest;
    assert_eq!(adversarial, ordinary);
    Ok(())
}

#[test]
fn a_variant_plan_assigns_area_a_from_the_first_tick_after_the_cut() -> TestResult {
    let cut = FactualHeadV1 {
        tick: 2,
        last_seq: Seq::from_u64(7),
    };
    let plan = SocietyPlanVariantV1::Ordinary.plan(&fork_point(cut)?)?;
    plan.validate()?;
    assert_eq!(plan.parent_timeline_id, root_id().inner().to_bytes());
    assert_eq!((plan.parent_cut_seq, plan.parent_cut_tick), (7, 2));
    assert_eq!((plan.first_tick, plan.horizon_tick), (3, 6));
    assert_eq!(plan.plan_digest, plan.digest()?);
    assert_eq!(plan.interventions.len(), 1);
    let assigned = &plan.interventions[0];
    assert_eq!(assigned.target_schema_id, AREA_A_INTERVENTION_SCHEMA_ID);
    assert_eq!(assigned.target_field, AREA_A_INTERVENTION_FIELD);
    assert_eq!(assigned.effective_tick, 3);
    assert_eq!(assigned.value_digest, intervention_value_digest_v1(250_000));
    assert_eq!(SocietyPlanVariantV1::Ordinary.value_micro(), 250_000);
    assert_eq!(SocietyPlanVariantV1::Adversarial.value_micro(), -750_000);
    Ok(())
}

/// A factual head at `tick`.
const fn cut_at(tick: u64) -> FactualHeadV1 {
    FactualHeadV1 {
        tick,
        last_seq: Seq::from_u64(7),
    }
}

#[test]
fn a_horizon_past_the_last_tick_is_out_of_bounds() -> TestResult {
    let variant = SocietyPlanVariantV1::Ordinary;
    let last = variant.plan(&fork_point(cut_at(u64::MAX - 4))?)?;
    assert_eq!(
        (last.first_tick, last.horizon_tick),
        (u64::MAX - 3, u64::MAX)
    );
    let out_of_bounds = Err(CounterfactualPlanContractErrorV1::FieldOutOfBounds);
    for tick in [u64::MAX - 3, u64::MAX] {
        assert_eq!(variant.plan(&fork_point(cut_at(tick))?), out_of_bounds);
        let point = fork_point(cut_at(tick))?;
        assert_eq!(society_plan_v1(&point, Vec::new()), out_of_bounds);
    }
    Ok(())
}

#[test]
fn a_plan_that_breaks_a_cfp1_rule_is_refused() -> TestResult {
    use CounterfactualPlanContractErrorV1 as Plan;
    use InterventionContractErrorV1 as Int1;

    // The window of this point is Ticks 3 to 6.
    let point = fork_point(cut_at(2))?;
    let digest = intervention_value_digest_v1(250_000);
    let at = |id, tick| society_intervention_v1(SocietyArea::A, id, tick, digest);
    let mut unencodable = at(FIRST_ID, 3);
    unencodable.rationale = "x".repeat(4_097);
    let cases = [
        (Vec::new(), Plan::Intervention(Int1::FieldOutOfBounds)),
        (
            vec![at(FIRST_ID, 3); 1_025],
            Plan::Intervention(Int1::FieldOutOfBounds),
        ),
        (
            vec![unencodable],
            Plan::Intervention(Int1::FieldOutOfBounds),
        ),
        (
            vec![at(SECOND_ID, 4), at(FIRST_ID, 3)],
            Plan::Intervention(Int1::NonCanonicalOrder),
        ),
        (
            vec![at(FIRST_ID, 3), at(FIRST_ID, 4)],
            Plan::Intervention(Int1::DuplicateIdentity),
        ),
        (vec![at(FIRST_ID, 2)], Plan::InterventionBeforeCut),
        (vec![at(FIRST_ID, 7)], Plan::FieldOutOfBounds),
    ];
    for (interventions, expected) in cases {
        assert_eq!(society_plan_v1(&point, interventions), Err(expected));
    }

    let no_parent = SocietyForkPointV1 {
        parent: TimelineId::from_ulid(Ulid(0)),
        ..point.clone()
    };
    let no_cut_digest = SocietyForkPointV1 {
        parent_cut_digest: [0; 32],
        ..point
    };
    for broken in [no_parent, no_cut_digest] {
        let refused = SocietyPlanVariantV1::Ordinary.plan(&broken);
        assert_eq!(refused, Err(Plan::FieldOutOfBounds));
    }
    Ok(())
}

#[test]
fn the_value_port_holds_no_bytes_for_an_unknown_digest() -> TestResult {
    let values = SocietyInterventionValuesV1::of_variants();
    assert_eq!(
        values.value_bytes(&intervention_value_digest_v1(250_000))?,
        Some(intervention_value_cbor_v1(250_000))
    );
    assert_eq!(
        values.value_bytes(&intervention_value_digest_v1(-750_000))?,
        Some(intervention_value_cbor_v1(-750_000))
    );
    assert_eq!(
        values.value_bytes(&intervention_value_digest_v1(750_000))?,
        None
    );
    Ok(())
}

/// 250,000 micro-units from the first Tick, then 750,000 from the second:
/// area A follows the later value and names both Interventions.
fn a_later_intervention_replaces_the_value<B: Backend>() -> TestResult {
    let mut fork = fork::<B>(&scenario())?;
    let cut = fork.history.cut;
    let moderate = intervention_value_digest_v1(250_000);
    let larger = intervention_value_digest_v1(750_000);
    let first = society_intervention_v1(SocietyArea::A, FIRST_ID, cut.tick + 1, moderate);
    let second = society_intervention_v1(SocietyArea::A, SECOND_ID, cut.tick + 2, larger);
    let roots = [first.digest()?, second.digest()?];
    let interventions = vec![first, second];
    let mut host = host_for(society_plan_v1(&fork_point(cut)?, interventions)?)?;
    let held = [250_000, 750_000].map(intervention_value_cbor_v1);
    host.values = SocietyInterventionValuesV1::new(held.into());
    let (recomputed, graph) = recompute(&mut fork, &host)?;
    assert_eq!(recomputed.run.failure, None);
    assert_eq!(
        recomputed.values,
        vec![
            [0.25, 0.0, 0.0],
            [0.75, 0.125, 0.0],
            [0.75, 0.375, 0.09375],
            [0.75, 0.375, 0.28125],
        ]
    );
    let a = output_node(&graph, &fork.registry, (host.plan.first_tick + 1, 0))?;
    for root in roots {
        assert!(a.input_digests.contains(&root));
    }
    Ok(())
}

#[test]
fn memory_a_later_intervention_replaces_the_value() -> TestResult {
    a_later_intervention_replaces_the_value::<MemoryStore>()
}

#[test]
fn sqlite_a_later_intervention_replaces_the_value() -> TestResult {
    a_later_intervention_replaces_the_value::<SqliteStore>()
}

/// Area A cannot decode a byte string, so the Tick is a `PluginFailure`.
fn a_value_that_is_not_an_integer_fails_the_tick<B: Backend>() -> TestResult {
    let mut fork = fork::<B>(&scenario())?;
    let cut = fork.history.cut;
    let bytes = vec![0x40];
    let digest = intervention_value_digest_of_bytes_v1(&bytes);
    let assigned = society_intervention_v1(SocietyArea::A, FIRST_ID, cut.tick + 1, digest);
    let interventions = vec![assigned];
    let plan = society_plan_v1(&fork_point(cut)?, interventions)?;
    let History { store, .. } = &fork.history;
    let mut stager = RegistryBackedStagerV1::new(
        &mut fork.registry,
        fork_id(),
        fork_ancestry(store, fork_id())?,
        cut.last_seq,
        fork.prefix.clone(),
    );
    let declared = declare_generation(
        &mut stager,
        &SocietyInterventionValuesV1::new(vec![bytes]),
        store,
        &plan,
        generation(),
        (plan.first_tick, plan.parent_cut_seq),
    );
    assert_eq!(declared, Err(CounterfactualAdmissionErrorV1::PluginFailure));
    Ok(())
}

#[test]
fn memory_a_value_that_is_not_an_integer_fails_the_tick() -> TestResult {
    a_value_that_is_not_an_integer_fails_the_tick::<MemoryStore>()
}

#[test]
fn sqlite_a_value_that_is_not_an_integer_fails_the_tick() -> TestResult {
    a_value_that_is_not_an_integer_fails_the_tick::<SqliteStore>()
}

#[test]
fn an_intervention_names_the_target_of_its_area() {
    let cases = [
        (SocietyArea::A, 7001, "area-a", "signal_a"),
        (SocietyArea::B, 7002, "area-b", "signal_b"),
        (SocietyArea::C, 7003, "area-c", "signal_c"),
    ];
    for (area, schema, entity_id, field) in cases {
        let assigned = society_intervention_v1(area, FIRST_ID, 3, [5; 32]);
        assert_eq!(assigned.target_schema_id, schema);
        assert_eq!(assigned.target_entity_id, entity_id);
        assert_eq!(assigned.target_field, field);
        assert_eq!(assigned.effective_tick, 3);
        assert_eq!(assigned.value_digest, [5; 32]);
    }
}

/// What the area at `position` names as the inputs of its output in `tick`,
/// besides its own step node.
fn named_inputs(
    graph: &ValidatedDependencyGraphV1,
    registry: &PluginRegistry,
    (tick, position): (u64, usize),
) -> TestResult<Vec<[u8; 32]>> {
    let output = output_node(graph, registry, (tick, position))?;
    let step = graph
        .nodes()
        .iter()
        .find(|node| {
            let at = &node.node;
            (at.tick, at.owner_id.as_str(), at.output_ordinal)
                == (tick, output.node.owner_id.as_str(), 0)
        })
        .ok_or("the step is not recorded")?;
    Ok(output
        .input_digests
        .iter()
        .copied()
        .filter(|digest| *digest != step.node.artifact_digest)
        .collect())
}

/// The five-Tick plan that sets area A to 250,000 micro-units from the first
/// Tick and `area` to -750,000 from the fourth, with the digest of the latter
/// Intervention.
fn later_set_plan(
    cut: FactualHeadV1,
    area: SocietyArea,
) -> TestResult<(CounterfactualPlanV1, [u8; 32])> {
    let first_tick = cut.tick + 1;
    let moderate = intervention_value_digest_v1(250_000);
    let opposite = intervention_value_digest_v1(-750_000);
    let on_a = society_intervention_v1(SocietyArea::A, FIRST_ID, first_tick, moderate);
    let later = society_intervention_v1(area, SECOND_ID, first_tick + 3, opposite);
    let root = later.digest()?;
    let point = SocietyForkPointV1 {
        ticks: NonZeroU64::new(5).ok_or("no Ticks")?,
        ..fork_point(cut)?
    };
    Ok((society_plan_v1(&point, vec![on_a, later])?, root))
}

/// Area A set to 250,000 micro-units from the first Tick, and `area`, at
/// `position`, set to -750,000 from the fourth, over five Ticks. Before the
/// fourth Tick `area` names its neighbour's outputs; from then on it names
/// only its Intervention.
fn a_value_set_later<B: Backend>(
    (area, position): (SocietyArea, usize),
    expected: [TickValues; 5],
) -> TestResult<Recomputed> {
    let mut fork = fork::<B>(&scenario())?;
    let cut = fork.history.cut;
    let first_tick = cut.tick + 1;
    let (plan, root) = later_set_plan(cut, area)?;
    let host = host_for(plan)?;
    let (recomputed, graph) = recompute(&mut fork, &host)?;
    assert_eq!(recomputed.run.failure, None);
    assert_eq!(recomputed.run.checkpoints.len(), 5);
    assert_eq!(recomputed.values, expected);
    assert_eq!(recomputed.recorded_graph, recomputed.published_graph);
    let named = |tick, position| named_inputs(&graph, &fork.registry, (tick, position));
    let neighbour = |tick| {
        output_node(&graph, &fork.registry, (tick, position - 1))
            .map(|output| output.node.artifact_digest)
    };
    let mut reacted_to = vec![neighbour(first_tick)?, neighbour(first_tick + 1)?];
    reacted_to.sort_unstable();
    assert_eq!(named(first_tick + 2, position)?, reacted_to);
    for tick in [first_tick + 3, first_tick + 4] {
        assert_eq!(named(tick, position)?, vec![root]);
    }
    Ok(recomputed)
}

/// A value set on area B replaces its reaction, and C follows it one Tick
/// later; a value set on area C changes no other area.
fn a_value_set_on_b_or_c_replaces_its_reaction<B: Backend>() -> TestResult<[Recomputed; 2]> {
    let on_b = a_value_set_later::<B>(
        (SocietyArea::B, 1),
        [
            [0.25, 0.0, 0.0],
            [0.25, 0.125, 0.0],
            [0.25, 0.125, 0.09375],
            [0.25, -0.75, 0.09375],
            [0.25, -0.75, -0.5625],
        ],
    )?;
    let on_c = a_value_set_later::<B>(
        (SocietyArea::C, 2),
        [
            [0.25, 0.0, 0.0],
            [0.25, 0.125, 0.0],
            [0.25, 0.125, 0.09375],
            [0.25, 0.125, -0.75],
            [0.25, 0.125, -0.75],
        ],
    )?;
    Ok([on_b, on_c])
}

#[test]
fn both_stores_reach_identical_digests_when_b_or_c_is_set() -> TestResult {
    let memory = a_value_set_on_b_or_c_replaces_its_reaction::<MemoryStore>()?;
    let sqlite = a_value_set_on_b_or_c_replaces_its_reaction::<SqliteStore>()?;
    assert_eq!(memory, sqlite);
    Ok(())
}

/// Two independent hosts, with their own stores, Event IDs and wall times,
/// that hold the same factual history reach the same checkpoints, result and
/// graph digests.
#[test]
fn independent_hosts_reach_identical_authoritative_digests() -> TestResult {
    let scenario = scenario();
    let memory = run_variant::<MemoryStore>(&scenario, SocietyPlanVariantV1::Adversarial)?;
    let sqlite = run_variant::<SqliteStore>(&scenario, SocietyPlanVariantV1::Adversarial)?;
    assert_eq!(memory, sqlite);
    Ok(())
}

/// The sealed `CFP1` bytes of the ordinary and the adversarial Fork, and of
/// the runs that set area B or C later.
fn sealed_plans() -> TestResult<Vec<Vec<u8>>> {
    let cut = factual_history::<SqliteStore>(&scenario())?.cut;
    let variants = [
        SocietyPlanVariantV1::Ordinary,
        SocietyPlanVariantV1::Adversarial,
    ];
    let mut plans = Vec::new();
    for variant in variants {
        plans.push(host(cut, variant)?.plan.to_canonical_cbor()?);
    }
    for area in [SocietyArea::B, SocietyArea::C] {
        plans.push(later_set_plan(cut, area)?.0.to_canonical_cbor()?);
    }
    Ok(plans)
}

/// Recompute one sealed plan on this host, with its own store and registry.
fn recompute_sealed(plan: &[u8]) -> TestResult<Recomputed> {
    let mut fork = fork::<SqliteStore>(&scenario())?;
    let host = host_for(CounterfactualPlanV1::from_canonical_cbor(plan)?)?;
    let ticks = host.plan.horizon_tick - host.plan.first_tick + 1;
    let (recomputed, _) = recompute(&mut fork, &host)?;
    assert_eq!(u64::try_from(recomputed.run.checkpoints.len())?, ticks);
    Ok(recomputed)
}

fn run_sealed(plan: &[u8]) -> TestResult<Authoritative> {
    let recomputed = recompute_sealed(plan)?;
    assert_eq!(recomputed.run.failure, None);
    assert_eq!(recomputed.recorded_graph, recomputed.published_graph);
    let result = CounterfactualResultV1::from_canonical_cbor(&recomputed.run.result)?;
    Ok((
        recomputed.run.checkpoints,
        result.suffix_digest,
        recomputed.recorded_graph,
    ))
}

fn run_all_sealed(plans: &[Vec<u8>]) -> TestResult<Vec<Authoritative>> {
    plans.iter().map(|plan| run_sealed(plan)).collect()
}

/// Fail unless this process holds no capability, runs under the address-family
/// filter and has no route off the host.
fn assert_air_gapped() -> TestResult {
    let status = fs::read_to_string("/proc/self/status")?;
    for expected in [
        "CapInh:\t0000000000000000",
        "CapPrm:\t0000000000000000",
        "CapEff:\t0000000000000000",
        "CapBnd:\t0000000000000000",
        "CapAmb:\t0000000000000000",
        "NoNewPrivs:\t1",
        "Seccomp:\t2",
    ] {
        assert!(status.lines().any(|line| line == expected), "{expected}");
    }
    // Only the header line: a namespace of its own with no route at all.
    let routes = fs::read_to_string("/proc/self/net/route")?;
    assert_eq!(routes.lines().count(), 1, "{routes}");
    let documentation_address = SocketAddr::from(([192, 0, 2, 1], 9));
    let refused = TcpStream::connect_timeout(&documentation_address, Duration::from_secs(1))
        .err()
        .and_then(|error| error.raw_os_error());
    assert_eq!(refused, Some(NETWORK_UNREACHABLE));
    Ok(())
}

fn write_exchange<T: serde::Serialize + ?Sized>(path: &Path, value: &T) -> TestResult {
    fs::write(path, serde_json::to_vec(value)?)?;
    Ok(())
}

fn read_exchange<T: serde::de::DeserializeOwned>(path: &Path) -> TestResult<T> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

/// The Air-Gapped child: run the plans the parent sealed.
fn run_air_gapped_child(exchange: &Path) -> TestResult {
    assert_air_gapped()?;
    let plans: Vec<Vec<u8>> = read_exchange(&exchange.join(PLANS_FILE))?;
    let digests = run_all_sealed(&plans)?;
    write_exchange(&exchange.join(DIGESTS_FILE), &digests)
}

/// Re-execute this test in the Air-Gapped test shape over `exchange`.
fn reexecute_air_gapped(exchange: &Path) -> TestResult {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/air-gapped-namespace.sh");
    let status = Command::new(script)
        .arg(std::env::current_exe()?)
        .args(["--exact", AIR_GAPPED_TEST, "--nocapture"])
        .env(EXCHANGE, exchange)
        .status()?;
    assert!(status.success(), "the Air-Gapped run failed: {status}");
    Ok(())
}

fn run_in_air_gapped_namespace(plans: &[Vec<u8>]) -> TestResult<Vec<Authoritative>> {
    let exchange = tempfile::tempdir()?;
    write_exchange(&exchange.path().join(PLANS_FILE), plans)?;
    reexecute_air_gapped(exchange.path())?;
    read_exchange(&exchange.path().join(DIGESTS_FILE))
}

fn compare_local_with_air_gapped() -> TestResult {
    let plans = sealed_plans()?;
    let local = run_all_sealed(&plans)?;
    for (index, run) in local.iter().enumerate() {
        assert!(!local[index + 1..].contains(run));
    }
    assert_eq!(run_in_air_gapped_namespace(&plans)?, local);
    Ok(())
}

#[test]
fn local_and_air_gapped_hosts_reach_identical_digests() -> TestResult {
    std::env::var_os(EXCHANGE).map_or_else(compare_local_with_air_gapped, |exchange| {
        run_air_gapped_child(Path::new(&exchange))
    })
}

/// The Ticks and assignments of the largest society Fork.
const WORST_TICKS: u64 = 1_280;
const WORST_INTERVENTIONS: u16 = 1_024;
/// Set to print how long the read of the largest Fork took.
const MEASURE: &str = "PIGLOROS_MEASURE_EVIDENCE";

/// A Fork cut after the root's input Event, before any factual Tick.
fn fork_without_ticks<B: Backend>(
    scenario: &SocietyScenarioV1,
    gate: Arc<ErasureContainmentGateV1>,
    mut store: B,
) -> TestResult<Fork<B>> {
    seed_root(&mut store)?;
    let cut = FactualHeadV1 {
        tick: 0,
        last_seq: Seq::from_u64(1),
    };
    let history = History { store, gate, cut };
    let (registry, prefix) = restored(&history, scenario)?;
    let mut fork = Fork {
        history,
        registry,
        prefix,
    };
    fork.history.store.create_timeline_with_meta(TimelineMeta {
        id: fork_id(),
        ..TimelineMeta::forked_from(root_id(), cut.last_seq, "counterfactual")
    })?;
    Ok(fork)
}

/// A plan of `ticks` Ticks that recomputes the whole suffix from the cut.
fn full_suffix_plan(
    cut: FactualHeadV1,
    ticks: u64,
    interventions: Vec<InterventionV1>,
) -> TestResult<CounterfactualPlanV1> {
    let point = SocietyForkPointV1 {
        ticks: NonZeroU64::new(ticks).ok_or("no Ticks")?,
        ..fork_point(cut)?
    };
    let mut plan = society_plan_v1(&point, interventions)?;
    plan.unknown_edge_policy = UnknownEdgePolicyV1::FullSuffixFromCut;
    plan.plan_digest = plan.digest()?;
    plan.validate()?;
    Ok(plan)
}

/// The evidence of the Fork's generation, with the longest single step.
fn evidence<B: Backend>(fork: &Fork<B>, host: &Host) -> TestResult<(ForkEvidenceV1, Duration)> {
    let store = &fork.history.store;
    let mut read = ForkEvidenceReadV1::begin(
        store,
        &host.plan,
        generation(),
        MAX_EVIDENCE_DECLARED_INPUTS_V1,
    )?;
    let mut longest = Duration::ZERO;
    loop {
        let started = Instant::now();
        let done = read.step(store)?;
        longest = longest.max(started.elapsed());
        if done {
            break;
        }
    }
    let evidence = read.finish(&ForkEvidenceHostV1 {
        registry: &fork.registry,
        plugin_composition_digest: SOCIETY_COMPOSITION_DIGEST_V1,
        values: &host.values,
    })?;
    Ok((evidence, longest))
}

/// The three areas, forked at a cut with no factual Tick: every dependency of
/// the first Tick is recomputed, and only area A has an input.
fn the_first_tick_reads_back_its_inputs<B: Backend>() -> TestResult {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let store = B::open(&gate)?;
    let mut fork = fork_without_ticks::<B>(&scenario(), gate, store)?;
    let digest = intervention_value_digest_v1(250_000);
    let assigned = society_intervention_v1(SocietyArea::A, FIRST_ID, 1, digest);
    let plan = full_suffix_plan(fork.history.cut, 1, vec![assigned])?;
    let host = host_for(plan)?;
    let (recomputed, _) = recompute(&mut fork, &host)?;
    assert_eq!(recomputed.run.failure, None);

    let (read, _) = evidence(&fork, &host)?;
    let inputs: Vec<_> = read
        .reactions
        .iter()
        .map(|reaction| (reaction.inputs_total, reaction.inputs.clone()))
        .collect();
    let change = EvidenceChangeV1 {
        effective_tick: 1,
        ordinal: 0,
        entity_id: "area-a".to_owned(),
        field: AREA_A_INTERVENTION_FIELD.to_owned(),
        value_micro: 250_000,
    };
    let on_a = EvidenceInputV1::Intervention {
        change: change.clone(),
        rationale: "what if".to_owned(),
    };
    assert_eq!(
        inputs,
        vec![(1, vec![on_a]), (0, Vec::new()), (0, Vec::new())]
    );
    let knowledge = read.knowledge.ok_or("no knowledge")?;
    let changes: Vec<_> = knowledge.into_iter().map(|entry| entry.changes).collect();
    assert_eq!(changes, vec![vec![change], Vec::new(), Vec::new()]);
    Ok(())
}

#[test]
fn memory_the_first_tick_reads_back_its_inputs() -> TestResult {
    the_first_tick_reads_back_its_inputs::<MemoryStore>()
}

#[test]
fn sqlite_the_first_tick_reads_back_its_inputs() -> TestResult {
    the_first_tick_reads_back_its_inputs::<SqliteStore>()
}

/// Every assignment on area A, all from the first Tick.
fn worst_interventions() -> Vec<InterventionV1> {
    let digest = intervention_value_digest_v1(250_000);
    (0..WORST_INTERVENTIONS)
        .map(|index| {
            let mut assigned = society_intervention_v1(SocietyArea::A, FIRST_ID, 1, digest);
            assigned.intervention_id[..2].copy_from_slice(&index.to_be_bytes());
            assigned.ordinal = u32::from(index);
            assigned
        })
        .collect()
}

/// One node row of the Fork's generation.
struct NodeRow<'a> {
    tick: u64,
    position: usize,
    owner: &'a str,
    ordinal: u32,
    schema_id: u32,
    digest: Hash,
    inputs: Vec<Hash>,
}

fn insert_node(
    insert: &mut rusqlite::Statement<'_>,
    template: &DependencyNodeRecordV1,
    mut row: NodeRow<'_>,
) -> TestResult {
    row.inputs.sort_unstable();
    let inputs: Vec<u8> = row
        .inputs
        .iter()
        .flat_map(|digest| *digest.as_bytes())
        .collect();
    insert.execute(rusqlite::params![
        fork_id().to_string(),
        1_i64,
        i64::try_from(row.tick)?,
        i64::try_from(row.position)?,
        row.owner,
        i64::from(row.ordinal),
        i64::from(row.schema_id),
        row.digest.as_bytes().as_slice(),
        i64::from(template.class().code()),
        i64::from(template.origin().code()),
        // The Fork has no owner, so its record holds these values as they are.
        encode_row_values_v1(&[&inputs, template.provenance_digest().as_bytes()]),
        i64::try_from(row.tick)?,
        i64::try_from((row.position - 1) * 2)? + i64::from(row.ordinal),
    ])?;
    Ok(())
}

/// The Events of one later Tick: one signal per area and the checkpoint.
fn tick_drafts(tick: u64) -> [EventDraft; 4] {
    let draft = |kind: &str| {
        EventDraft::new(
            entity(),
            Kind::new(kind),
            CanonicalBytes::from_vec(tick.to_be_bytes().to_vec()),
        )
    };
    [
        draft(SocietyArea::A.event_type()),
        draft(SocietyArea::B.event_type()),
        draft(SocietyArea::C.event_type()),
        draft("counterfactual.checkpoint"),
    ]
}

/// What the synthesized Ticks name: each area's step and outputs so far.
struct Chain {
    owners: Vec<String>,
    steps: Vec<Hash>,
    outputs: [Vec<Hash>; 3],
    roots: Vec<Hash>,
}

impl Chain {
    /// The step and output rows of the area at `index` in `tick`: A names
    /// every assignment, B and C every earlier output of their neighbour.
    fn rows<'a>(&'a self, tick: u64, index: usize, draft: &EventDraft) -> [NodeRow<'a>; 2] {
        let owner = self.owners[index].as_str();
        let position = index + 1;
        let digest = |ordinal, schema_id| {
            let key = FactualNodeKeyV1 {
                tick,
                scheduler_position: u32::try_from(position).unwrap_or(u32::MAX),
                owner,
                output_ordinal: ordinal,
                schema_id,
            };
            factual_artifact_digest(fork_id(), key, factual_output_content_digest(draft))
        };
        let step = digest(0, FACTUAL_STEP_SCHEMA_ID_V1);
        let output = factual_event_schema_id(draft.event_type.as_str());
        let mut inputs = index
            .checked_sub(1)
            .map_or_else(|| self.roots.clone(), |from| self.outputs[from].clone());
        inputs.push(step);
        [
            NodeRow {
                tick,
                position,
                owner,
                ordinal: 0,
                schema_id: FACTUAL_STEP_SCHEMA_ID_V1,
                digest: step,
                inputs: vec![self.steps[index]],
            },
            NodeRow {
                tick,
                position,
                owner,
                ordinal: 1,
                schema_id: output,
                digest: digest(1, output),
                inputs,
            },
        ]
    }
}

/// Every node the admitted first Tick recorded.
fn first_tick_nodes(store: &SqliteStore) -> TestResult<Vec<DependencyNodeRecordV1>> {
    let request = DependencyPageRequestV1::try_new(
        DependencyReadScopeV1::ForkGeneration(generation()),
        None,
        MAX_DEPENDENCY_PAGE_ROWS_V1,
    )?;
    let mut page = store.read_dependency_nodes(&request)?;
    let mut nodes = page.items().to_vec();
    while let Some(after) = page.next().cloned() {
        let request = DependencyPageRequestV1::try_new(
            DependencyReadScopeV1::ForkGeneration(generation()),
            Some(after),
            MAX_DEPENDENCY_PAGE_ROWS_V1,
        )?;
        page = store.read_dependency_nodes(&request)?;
        nodes.extend_from_slice(page.items());
    }
    Ok(nodes)
}

/// Record Ticks 2 to [`WORST_TICKS`] as the areas would have, writing the
/// Events through the store and the node rows into its tables; running 1,280
/// recomputation Ticks would take far longer than the read it measures.
fn extend_to_the_worst_case(
    fork: &mut Fork<SqliteStore>,
    path: &str,
    roots: Vec<Hash>,
) -> TestResult {
    let mut chain = Chain {
        owners: vec![String::new(); 3],
        steps: vec![Hash::zero(); 3],
        outputs: [Vec::new(), Vec::new(), Vec::new()],
        roots,
    };
    let nodes = first_tick_nodes(&fork.history.store)?;
    let mut template = None;
    for node in &nodes {
        let at = node.coordinate();
        let Some(index) = usize::try_from(at.scheduler_position())?.checked_sub(1) else {
            continue;
        };
        at.owner_id().clone_into(&mut chain.owners[index]);
        if at.output_ordinal() == 0 {
            chain.steps[index] = at.artifact_digest();
        } else {
            chain.outputs[index].push(at.artifact_digest());
            template = Some(node.clone());
        }
    }
    let template = template.ok_or("the first Tick recorded no output")?;

    let drafts: Vec<EventDraft> = (2..=WORST_TICKS).flat_map(tick_drafts).collect();
    fork.history.store.append(fork_id(), &drafts)?;

    let mut connection = rusqlite::Connection::open(path)?;
    let transaction = connection.transaction()?;
    {
        let mut insert = transaction.prepare(
            "INSERT INTO counterfactual_dependency_nodes
             (timeline_id, generation, tick, scheduler_position, owner_id, output_ordinal,
              schema_id, artifact_digest, class, origin, sealed, record_tick, record_position,
              first_edge, edge_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 0, 0)",
        )?;
        // A node row opens by its Tick's record row, which counts nothing against
        // the capacity these Ticks are written past.
        let mut record = transaction.prepare(
            "INSERT INTO counterfactual_dependency_records
             (timeline_id, generation, record_tick, node_count, edge_count, input_count)
             VALUES (?1, 1, ?2, 0, 0, 0)",
        )?;
        for (tick, drafts) in (2..=WORST_TICKS).zip(drafts.chunks_exact(4)) {
            record.execute(rusqlite::params![
                fork_id().to_string(),
                i64::try_from(tick)?
            ])?;
            // C first, so B's outputs are still those of earlier Ticks, and
            // likewise B before A.
            for index in [2, 1, 0] {
                let [step, output] = chain.rows(tick, index, &drafts[index]);
                let (step_digest, output_digest) = (step.digest, output.digest);
                insert_node(&mut insert, &template, step)?;
                insert_node(&mut insert, &template, output)?;
                chain.steps[index] = step_digest;
                chain.outputs[index].push(output_digest);
            }
        }
    }
    transaction.commit()?;
    Ok(())
}

/// The `SQLite` file at `path`, bound to an open erasure gate.
fn open_file(path: &str, gate: &Arc<ErasureContainmentGateV1>) -> TestResult<SqliteStore> {
    let mut store = SqliteStore::open(path)?;
    store.bind_erasure_gate(Arc::clone(gate))?;
    Ok(store)
}

/// The largest society Fork, built over one admitted first Tick.
fn worst_case_fork(path: &str) -> TestResult<(Fork<SqliteStore>, Host)> {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let store = open_file(path, &gate)?;
    let mut fork = fork_without_ticks(&scenario(), gate, store)?;
    let interventions = worst_interventions();
    let roots = interventions
        .iter()
        .map(|assigned| assigned.digest().map(Hash::from_bytes))
        .collect::<Result<Vec<_>, _>>()?;
    let host = host_for(full_suffix_plan(fork.history.cut, 1, interventions)?)?;
    let (recomputed, _) = recompute(&mut fork, &host)?;
    assert_eq!(recomputed.run.failure, None);
    extend_to_the_worst_case(&mut fork, path, roots)?;
    // The first handle refuses to read after another connection has written.
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    fork.history.store = open_file(path, &gate)?;
    Ok((fork, host))
}

#[test]
fn sqlite_reads_back_the_largest_fork() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("largest.db");
    let (fork, host) = worst_case_fork(path.to_str().ok_or("not a text path")?)?;

    let started = Instant::now();
    let (read, longest) = evidence(&fork, &host)?;
    let elapsed = started.elapsed();
    if std::env::var_os(MEASURE).is_some() {
        writeln!(
            std::io::stderr(),
            "evidence read of the largest Fork: {elapsed:?} in all, {longest:?} in its longest \
             store step, against a budget of 5 s in a release build"
        )?;
    }

    assert_eq!(read.reactions.len() as u64, 3 * WORST_TICKS);
    let last: Vec<_> = read.reactions[read.reactions.len() - 3..]
        .iter()
        .map(|reaction| (reaction.tick, reaction.inputs_total, reaction.inputs.len()))
        .collect();
    assert_eq!(
        last,
        vec![
            (WORST_TICKS, 1_024, 16),
            (WORST_TICKS, 1_279, 16),
            (WORST_TICKS, 1_279, 16)
        ]
    );
    let knowledge = read.knowledge.ok_or("no knowledge")?;
    assert_eq!(knowledge[0].changes_total, 1_024);
    Ok(())
}

#[path = "fork_parity/verified_exact.rs"]
mod fork_parity;
