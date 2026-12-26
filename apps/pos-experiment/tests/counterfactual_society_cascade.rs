//! A second-order cascade across the three society areas in a counterfactual
//! Fork.
//!
//! The factual history runs the area Drivers with no Intervention. A Fork cut
//! from it is recomputed with an Intervention on area A: area B reacts to
//! area A one Tick later, and area C to area B one Tick after that, each from
//! the provisional Events of the earlier Ticks of the same generation. Area A
//! emits the assigned value, whose bytes the host's value port resolves by the
//! digest the plan binds.
//!
//! The same sealed plans also run in the Air-Gapped test shape of
//! `scripts/air-gapped-namespace.sh`: the test binary re-executes itself in a
//! network namespace and must reach the digests the Local run reached.

#![cfg(target_os = "linux")]

use std::error::Error;
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use pos_conformance::counterfactual::plan::{
    CounterfactualPlanV1, FrozenArtifactDescriptorV1, PlanExecutionProfileRefV1,
    PlanTrustPolicyRefV1,
};
use pos_conformance::counterfactual::result::CounterfactualResultV1;
use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, ExecutionProfileV1,
    ReplayClaimV1, TrustPolicySnapshotV1, UnknownEdgePolicyV1,
};
use pos_core::{
    factual_classification_bundle_digest, fork_ancestry, AppendDedupKey, AppendDedupScope,
    AppendIdentity, ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1,
    ArtifactStateV1, ArtifactTransitionRuleV1, AuthorityTrustRootSealV1, CanonicalBytes, CoreError,
    CounterfactualDependencyReadPortV1, CounterfactualDependencyRecordingPortV1,
    CounterfactualFactsV1, CounterfactualStoreErrorV1, CounterfactualStorePortV1,
    DependencyEdgeRecordV1, DependencyNodeRecordV1, DependencyPageRequestV1, DependencyPageV1,
    EntityId, ErasureArtifactClassV1, ErasureContainmentGateV1, ErasureReferenceV1,
    ErasureReplayClaimV1, Event, EventDraft, EventStore, FactualHeadV1, FactualPrefixReadPortV1,
    ForkGenerationV1, Hash, Kind, PipelineAttemptIdV1, PipelineEvidenceRefV1,
    PipelineSecurityRevisionsV1, RegisteredArtifactV1, ReplayClaimEvaluationV1,
    ReplayClaimEvaluatorV1, Seq, SeqRange, TimelineId, TimelineMeta,
};
use pos_plugin_society::{
    decode_signal, SocietyArea, SocietyAreaDriver, SocietyAreaPlugin, AREA_A_INTERVENTION_FIELD,
    AREA_A_INTERVENTION_SCHEMA_ID, AREA_B_REACTION_VALUE, AREA_C_REACTION_VALUE,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualAdmissionErrorV1, CounterfactualAdmissionRequestV1, CounterfactualCoordinatorV1,
    CounterfactualForkAppendAuthorityV1, CounterfactualFrontierDerivationV1,
    CounterfactualFrontierSourceV1, CounterfactualFrozenArtifactsV1, CounterfactualHostPreflightV1,
    CounterfactualInterventionAuthorityV1, FrozenArtifactAvailabilityV1, GenericForksOnlyV1,
    InterventionDecisionV1,
};
use pos_runtime::counterfactual::declared_generation::declare_generation;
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
const ROOM_ID: &str = "room.society";
const ROOM_DIGEST: [u8; 32] = [2; 32];
const COMPOSITION_DIGEST: [u8; 32] = [6; 32];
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

/// The assigned value of the ordinary Fork, in micro-units.
const ORDINARY_MICRO: i64 = 250_000;
/// The assigned value of the adversarial Fork, in micro-units.
const ADVERSARIAL_MICRO: i64 = 750_000;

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

/// The three area Plugins. Owner IDs derive from policy identity, name and
/// rank, not `PluginId`, so every registry of the area Drivers derives the same
/// ones.
fn area_plugins() -> [SocietyAreaPlugin; 3] {
    SocietyArea::all().map(SocietyAreaPlugin::new)
}

fn registry(
    gate: &Arc<ErasureContainmentGateV1>,
    plugins: &[SocietyAreaPlugin; 3],
) -> TestResult<PluginRegistry> {
    let mut registry =
        PluginRegistry::new().with_erasure_gate(Arc::<ErasureContainmentGateV1>::clone(gate));
    for (plugin, area) in plugins.iter().zip(SocietyArea::all()) {
        let driver = SocietyAreaDriver::new(area, entity());
        registry.register_generated(plugin, None, Some(Box::new(driver)))?;
    }
    registry.compose_non_participant_drivers()?;
    Ok(registry)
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
    Ok(store)
}

fn factual_history<B: Backend>(plugins: &[SocietyAreaPlugin; 3]) -> TestResult<History<B>> {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let mut store = seeded_store::<B>(&gate)?;
    let mut factual = registry(&gate, plugins)?;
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

/// The two counterfactual variants: the plan differs only in the value.
#[derive(Clone, Copy)]
enum Variant {
    Ordinary,
    Adversarial,
}

impl Variant {
    const fn value_micro(self) -> i64 {
        match self {
            Self::Ordinary => ORDINARY_MICRO,
            Self::Adversarial => ADVERSARIAL_MICRO,
        }
    }

    const fn area_a_value(self) -> f64 {
        match self {
            Self::Ordinary => 0.25,
            Self::Adversarial => 0.75,
        }
    }
}

/// The value bytes the host holds, resolved by their digest.
struct Values(Vec<Vec<u8>>);

impl CounterfactualInterventionValueReadPortV1 for Values {
    fn value_bytes(&self, value_digest: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self
            .0
            .iter()
            .find(|value| intervention_value_digest_of_bytes_v1(value) == *value_digest)
            .cloned())
    }
}

/// The values of both variants.
fn scenario_values() -> Values {
    Values(
        [ORDINARY_MICRO, ADVERSARIAL_MICRO]
            .map(intervention_value_cbor_v1)
            .into(),
    )
}

fn intervention(id: u8, effective_tick: u64, value_digest: [u8; 32]) -> InterventionV1 {
    InterventionV1 {
        intervention_id: [id; 16],
        target_schema_id: AREA_A_INTERVENTION_SCHEMA_ID,
        target_entity_id: "body".to_owned(),
        target_field: AREA_A_INTERVENTION_FIELD.to_owned(),
        operation: InterventionOperationV1::AssignValue,
        value_digest,
        effective_tick,
        ordinal: 0,
        principal_id: "principal:operator".to_owned(),
        capability: "intervene".to_owned(),
        consent_epoch: 3,
        consent_decision_digest: [4; 32],
        rationale: "what if".to_owned(),
        provenance_digest: [6; 32],
    }
}

/// The plan and the host records it binds.
struct Host {
    plan: CounterfactualPlanV1,
    profile: ExecutionProfileV1,
    snapshot: TrustPolicySnapshotV1,
    claim: ReplayClaimEvaluationV1,
}

fn execution_profile() -> TestResult<ExecutionProfileV1> {
    let bytes = draft_execution_profile_bytes_v1("deterministic-local-v1")?;
    Ok(ExecutionProfileV1::from_canonical_cbor(&bytes)?)
}

fn trust_snapshot() -> TestResult<TrustPolicySnapshotV1> {
    let bytes = draft_trust_policy_snapshot_bytes_v1()?;
    Ok(TrustPolicySnapshotV1::from_canonical_cbor(&bytes)?)
}

fn host(cut: FactualHeadV1, variant: Variant) -> TestResult<Host> {
    let plan = sealed_plan(cut, variant, &execution_profile()?, &trust_snapshot()?)?;
    host_for(plan)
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
    })
}

fn sealed_plan(
    cut: FactualHeadV1,
    variant: Variant,
    profile: &ExecutionProfileV1,
    snapshot: &TrustPolicySnapshotV1,
) -> TestResult<CounterfactualPlanV1> {
    let digest = intervention_value_digest_v1(variant.value_micro());
    let interventions = vec![intervention(1, cut.tick + 1, digest)];
    plan_with(cut, interventions, profile, snapshot)
}

fn plan_with(
    cut: FactualHeadV1,
    interventions: Vec<InterventionV1>,
    profile: &ExecutionProfileV1,
    snapshot: &TrustPolicySnapshotV1,
) -> TestResult<CounterfactualPlanV1> {
    let first_tick = cut.tick + 1;
    let mut plan = CounterfactualPlanV1 {
        plan_id: [1; 16],
        room_id: ROOM_ID.to_owned(),
        room_digest: ROOM_DIGEST,
        parent_timeline_id: root_id().inner().to_bytes(),
        parent_cut_seq: cut.last_seq.as_u64(),
        parent_cut_tick: cut.tick,
        parent_cut_digest: [4; 32],
        first_tick,
        horizon_tick: first_tick + u64::try_from(TICKS - 1)?,
        interventions,
        exogenous_descriptors: Vec::new(),
        fixed_policy_descriptors: Vec::new(),
        classification_bundle_digest: *factual_classification_bundle_digest().as_bytes(),
        unknown_edge_policy: UnknownEdgePolicyV1::Reject,
        execution_profile: PlanExecutionProfileRefV1::from_execution_profile_v1(profile)?,
        trust_policy: PlanTrustPolicyRefV1::from_trust_policy_snapshot_v1(snapshot)?,
        plugin_composition_digest: COMPOSITION_DIGEST,
        scheduler_digest: [7; 32],
        numeric_profile_digest: [8; 32],
        budget_digest: [9; 32],
        failure_policy_digest: [10; 32],
        replay_claim: ReplayClaimV1::Exact,
        previous_plan_digest: None,
        plan_digest: [0; 32],
    };
    plan.plan_digest = plan.digest()?;
    Ok(plan)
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
    plugins: &[SocietyAreaPlugin; 3],
) -> TestResult<(PluginRegistry, Vec<Event>)> {
    let through = history.cut.last_seq;
    let range = SeqRange::bounded(Seq::from_u64(1), through);
    let prefix = history.store.read(root_id(), range)?;
    let mut registry = registry(&history.gate, plugins)?;
    let segment = TimelineHistorySegment::new(root_id(), through);
    registry.restore_driver_state(&[segment], &prefix)?;
    Ok((registry, prefix))
}

fn fork<B: Backend>(plugins: &[SocietyAreaPlugin; 3]) -> TestResult<Fork<B>> {
    let mut history = factual_history::<B>(plugins)?;
    let (registry, prefix) = restored(&history, plugins)?;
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
    let values = scenario_values();
    let derivation = published(&mut stager, &values, store, &host.plan)?;
    let admitted = admit_and_recompute(store, host, (&mut stager, &values), derivation)?;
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
    (stager, values): (&mut RegistryBackedStagerV1<'_>, &Values),
    derivation: CounterfactualFrontierDerivationV1,
) -> TestResult<Admitted> {
    let published_graph = derivation.frontier.dependency_graph_digest;
    let mut coordinator = CounterfactualCoordinatorV1::new(store);
    let receipt = coordinator.admit(
        &admission_request(host),
        &Authority,
        &mut Precomputed(derivation),
        stager,
        values,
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
        run: coordinator.recompute_suffix(&request, stager, values, &mut GenericForksOnlyV1)?,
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
    values: &Values,
    store: &mut B,
    plan: &CounterfactualPlanV1,
) -> TestResult<CounterfactualFrontierDerivationV1> {
    let derivation = dry_run(stager, values, &*store, plan)?;
    publish(store, plan, &derivation)?;
    Ok(derivation)
}

fn dry_run<B: Backend>(
    stager: &mut RegistryBackedStagerV1<'_>,
    values: &Values,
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
            room_id: ROOM_ID,
            room_digest: ROOM_DIGEST,
            plugin_composition_digest: COMPOSITION_DIGEST,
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

fn run_variant<B: Backend>(
    plugins: &[SocietyAreaPlugin; 3],
    variant: Variant,
) -> TestResult<Recomputed> {
    let mut fork = fork::<B>(plugins)?;
    let host = host(fork.history.cut, variant)?;
    let (recomputed, graph) = recompute(&mut fork, &host)?;
    assert_eq!(recomputed.run.failure, None);
    assert_eq!(recomputed.values, cascade(variant.area_a_value()));
    assert_eq!(recomputed.recorded_graph, recomputed.published_graph);
    assert_cascade_edges(&graph, &fork.registry, host.plan.first_tick)?;
    Ok(recomputed)
}

fn the_cascade_differs_between_the_factual_and_both_forks<B: Backend>() -> TestResult {
    let plugins = area_plugins();
    let history = factual_history::<B>(&plugins)?;
    let factual = tick_values(&history.store, root_id(), history.cut.last_seq)?;
    assert_eq!(factual, vec![[0.0; 3]; TICKS]);
    let ordinary = run_variant::<B>(&plugins, Variant::Ordinary)?;
    let adversarial = run_variant::<B>(&plugins, Variant::Adversarial)?;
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
    let ordinary = host(cut, Variant::Ordinary)?.plan;
    let mut adversarial = host(cut, Variant::Adversarial)?.plan;
    assert_ne!(adversarial, ordinary);
    adversarial.interventions[0].value_digest = ordinary.interventions[0].value_digest;
    adversarial.plan_digest = ordinary.plan_digest;
    assert_eq!(adversarial, ordinary);
    Ok(())
}

/// 250,000 micro-units from the first Tick, then 750,000 from the second:
/// area A follows the later value and names both Interventions.
fn a_later_intervention_replaces_the_value<B: Backend>() -> TestResult {
    let plugins = area_plugins();
    let mut fork = fork::<B>(&plugins)?;
    let cut = fork.history.cut;
    let first = intervention(1, cut.tick + 1, intervention_value_digest_v1(250_000));
    let second = intervention(2, cut.tick + 2, intervention_value_digest_v1(750_000));
    let roots = [first.digest()?, second.digest()?];
    let interventions = vec![first, second];
    let profile = execution_profile()?;
    let plan = plan_with(cut, interventions, &profile, &trust_snapshot()?)?;
    let host = host_for(plan)?;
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
    let plugins = area_plugins();
    let mut fork = fork::<B>(&plugins)?;
    let cut = fork.history.cut;
    let bytes = vec![0x40];
    let digest = intervention_value_digest_of_bytes_v1(&bytes);
    let interventions = vec![intervention(1, cut.tick + 1, digest)];
    let profile = execution_profile()?;
    let plan = plan_with(cut, interventions, &profile, &trust_snapshot()?)?;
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
        &Values(vec![bytes]),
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

/// Two independent hosts, with their own stores, Event IDs and wall times,
/// that hold the same factual history reach the same checkpoints, result and
/// graph digests.
#[test]
fn independent_hosts_reach_identical_authoritative_digests() -> TestResult {
    let plugins = area_plugins();
    let memory = run_variant::<MemoryStore>(&plugins, Variant::Adversarial)?;
    let sqlite = run_variant::<SqliteStore>(&plugins, Variant::Adversarial)?;
    assert_eq!(memory, sqlite);
    Ok(())
}

/// The sealed `CFP1` bytes of the ordinary and the adversarial Fork.
fn sealed_plans() -> TestResult<Vec<Vec<u8>>> {
    let cut = factual_history::<SqliteStore>(&area_plugins())?.cut;
    [Variant::Ordinary, Variant::Adversarial]
        .into_iter()
        .map(|variant| Ok(host(cut, variant)?.plan.to_canonical_cbor()?))
        .collect()
}

/// Recompute one sealed plan on this host, with its own store and registry.
fn recompute_sealed(plan: &[u8]) -> TestResult<Recomputed> {
    let mut fork = fork::<SqliteStore>(&area_plugins())?;
    let host = host_for(CounterfactualPlanV1::from_canonical_cbor(plan)?)?;
    let (recomputed, _) = recompute(&mut fork, &host)?;
    Ok(recomputed)
}

fn run_sealed(plan: &[u8]) -> TestResult<Authoritative> {
    let recomputed = recompute_sealed(plan)?;
    assert_eq!(recomputed.run.failure, None);
    assert_eq!(recomputed.run.checkpoints.len(), TICKS);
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
    assert_ne!(local[0], local[1]);
    assert_eq!(run_in_air_gapped_namespace(&plans)?, local);
    Ok(())
}

#[test]
fn local_and_air_gapped_hosts_reach_identical_digests() -> TestResult {
    std::env::var_os(EXCHANGE).map_or_else(compare_local_with_air_gapped, |exchange| {
        run_air_gapped_child(Path::new(&exchange))
    })
}
