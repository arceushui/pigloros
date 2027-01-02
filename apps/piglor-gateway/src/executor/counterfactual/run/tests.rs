use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use pos_conformance::counterfactual::frontier_artifacts::{
    FrontierArtifactErrorV1, UnknownEdgeCoordinateV1,
};
use pos_conformance::counterfactual::plan::{
    CounterfactualPlanContractErrorV1, CounterfactualPlanV1, FrozenArtifactDescriptorV1,
    PlanExecutionProfileRefV1, PlanTrustPolicyRefV1,
};
use pos_conformance::counterfactual::result::CounterfactualTerminalStateV1;
use pos_conformance::counterfactual::{InterventionOperationV1, InterventionV1};
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, DependencyNodeV1,
    ExecutionProfileV1, ReplayClaimV1, TrustPolicySnapshotV1, UnknownEdgePolicyV1,
};
use pos_core::{
    factual_classification_bundle_digest, factual_event_schema_id, fork_ancestry,
    ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, AuthorityTrustRootSealV1, CanonicalBytes, Capability,
    CounterfactualDependencyErrorV1, EntityId, ErasureArtifactClassV1, ErasureContainmentGateV1,
    ErasureInventoryPersistencePortV1, ErasureRecoveryLimitsV1, ErasureReferenceV1,
    ErasureReplayClaimV1, EventDraft, EventStore, FactualDependencyErrorV1, FactualHeadV1,
    FactualPrefixReadPortV1, PipelineContractErrorV1, PipelineSecurityRevisionsV1, Plugin,
    PluginId, RegisteredArtifactV1, ReplayClaimEvaluationV1, ReplayClaimEvaluatorV1, WallTime,
};
use pos_plugin_society::SocietyArea;
use pos_runtime::counterfactual::coordinator::{
    CounterfactualFrozenArtifactsV1, CounterfactualHostPreflightV1, FrozenArtifactAvailabilityV1,
    InterventionDecisionV1, MAX_INTERVENTION_VALUE_BYTES_V1,
};
use pos_runtime::counterfactual::intervention_value::intervention_value_cbor_v1;
use pos_runtime::counterfactual::request_plan::intervention_value_digest_v1;
use pos_runtime::counterfactual::suffix::{CounterfactualSuffixKeptV1, CounterfactualSuffixRunV1};
use pos_runtime::driver::InterventionTargetV1;
use pos_runtime::{
    DeclaredOutputV1, DirectInputRefV1, Driver, ErasureCoordinatorCompositionV1,
    ErasureExecutionHostV1, LocalScheduledAdmissionHostV1, ObservationView, RuntimeError,
    StepOutput, TimelineHistorySegment,
};
use pos_store::memory::MemoryStore;
use pos_store::ClassifiedProvenanceErrorV1;
use pos_time::counterfactual::frontier_source::MAX_GRAPH_SCAN_ROWS_V1;

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const ALPHA_EVENT: &str = "agent.run.alpha";
const DELTA_EVENT: &str = "agent.run.delta";
const INPUT_EVENT: &str = "agent.run.input";
const TARGET_FIELD: &str = "velocity";
const ENTITY: u128 = 7;
const ROOM_ID: &str = "room.alpha";
const ROOM_DIGEST: [u8; 32] = [2; 32];
const COMPOSITION_DIGEST: [u8; 32] = [6; 32];
const REVOCATION_EPOCH: u64 = 7;
const ERASURE_EPOCH: u64 = 8;
const FRONTIER_ID: [u8; 16] = [0x81; 16];
const INVALIDATION_ID: [u8; 16] = [0x91; 16];
const PROVENANCE: [u8; 32] = [0x82; 32];
const RESULT_ID: [u8; 16] = [0xa1; 16];
const EVALUATOR: [u8; 32] = [0xa2; 32];
const HORIZON_SPAN: u64 = 2;
/// The value the Intervention assigns, in micro-units.
const VALUE_MICRO: i64 = 1_500_000;
const STORE_IDENTITY: [u8; 32] = [0x5a; 32];
const BOUNDS: DependencyGraphBoundsV1 = DependencyGraphBoundsV1 {
    max_nodes: 5_000,
    max_edges: 5_000,
};

struct Spec {
    plugin: u128,
    name: &'static str,
    event_type: &'static str,
    subscriptions: &'static [&'static str],
    declares: bool,
}

const ALPHA: Spec = Spec {
    plugin: 0x6101,
    name: "alpha",
    event_type: ALPHA_EVENT,
    subscriptions: &[INPUT_EVENT],
    declares: true,
};

const DELTA: Spec = Spec {
    plugin: 0x6104,
    name: "delta",
    event_type: DELTA_EVENT,
    subscriptions: &[],
    declares: false,
};

struct TestPlugin {
    id: PluginId,
    name: &'static str,
    event_type: &'static str,
}

impl Plugin for TestPlugin {
    fn id(&self) -> PluginId {
        self.id
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![Kind::new(self.event_type)],
            owned_entity_kinds: Vec::new(),
            has_driver: true,
            has_reducer: false,
        }
    }
}

struct TestDriver {
    name: &'static str,
    event_type: &'static str,
    subscriptions: Vec<Kind>,
    declares: bool,
    names: Arc<AtomicBool>,
}

impl TestDriver {
    fn inputs(&self, observations: &ObservationView<'_>) -> Vec<DirectInputRefV1> {
        if self.declares && self.names.load(Ordering::SeqCst) {
            observations
                .interventions()
                .iter()
                .map(|input| DirectInputRefV1::NodeDigest {
                    digest: input.root(),
                })
                .collect()
        } else {
            Vec::new()
        }
    }
}

impl Driver for TestDriver {
    fn name(&self) -> &'static str {
        self.name
    }

    fn event_subscriptions(&self) -> &[Kind] {
        &self.subscriptions
    }

    fn intervention_targets(&self) -> Vec<InterventionTargetV1> {
        if self.declares {
            vec![InterventionTargetV1 {
                target_schema_id: factual_event_schema_id(self.event_type),
                target_field: TARGET_FIELD.to_owned(),
            }]
        } else {
            Vec::new()
        }
    }

    fn step(
        &mut self,
        _: TimelineId,
        observations: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        let payload =
            observations
                .interventions()
                .iter()
                .fold(b"run".to_vec(), |mut payload, input| {
                    payload.extend_from_slice(input.value());
                    payload
                });
        let draft = EventDraft::new(
            EntityId::from_ulid(Ulid::from(ENTITY)),
            Kind::new(self.event_type),
            CanonicalBytes::from_vec(payload),
        );
        let output = DeclaredOutputV1 {
            draft,
            direct_inputs: self.inputs(&observations),
        };
        Ok(StepOutput::declared(Vec::new(), vec![output]))
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

fn register(registry: &mut PluginRegistry, spec: &Spec, names: &Arc<AtomicBool>) -> TestResult {
    let plugin = TestPlugin {
        id: PluginId::from_ulid(Ulid::from(spec.plugin)),
        name: spec.name,
        event_type: spec.event_type,
    };
    let driver: Box<dyn Driver> = Box::new(TestDriver {
        name: spec.name,
        event_type: spec.event_type,
        subscriptions: spec.subscriptions.iter().copied().map(Kind::new).collect(),
        declares: spec.declares,
        names: Arc::clone(names),
    });
    registry.register_generated(&plugin, None, Some(driver))?;
    registry.compose_non_participant_drivers()?;
    Ok(())
}

fn registry(
    gate: &Arc<ErasureContainmentGateV1>,
    names: &Arc<AtomicBool>,
) -> TestResult<PluginRegistry> {
    let mut registry =
        PluginRegistry::new().with_erasure_gate(Arc::<ErasureContainmentGateV1>::clone(gate));
    register(&mut registry, &ALPHA, names)?;
    Ok(registry)
}

fn run_pass(
    store: &mut MemoryStore,
    registry: &mut PluginRegistry,
    timeline: TimelineId,
) -> TestResult<FactualHeadV1> {
    pass_through(store, registry, timeline)?;
    Ok(store.last_committed_factual_tick(timeline)?)
}

fn pass_through(
    store: &mut MemoryStore,
    registry: &mut PluginRegistry,
    timeline: TimelineId,
) -> TestResult {
    let host =
        LocalScheduledAdmissionHostV1::shared(&AuthorityTrustRootSealV1::for_composition_root())?;
    let revisions = host.observe(registry, store, timeline)?;
    let (through, drafts) = observed_drafts(store, registry, timeline)?;
    if drafts.is_empty() {
        commit_quiet(registry, through)
    } else {
        admit_head(host, store, registry, revisions, timeline)
    }
}

fn observed_drafts(
    store: &MemoryStore,
    registry: &mut PluginRegistry,
    timeline: TimelineId,
) -> TestResult<(Seq, Vec<EventDraft>)> {
    let events = store.read(timeline, SeqRange::all())?;
    let ancestry = fork_ancestry(store, timeline)?;
    let through = store.logical_head(timeline)?;
    let drafts = registry.step_all_anchored_with_events(timeline, &ancestry, through, &events)?;
    Ok((through, drafts))
}

fn commit_quiet(registry: &mut PluginRegistry, through: Seq) -> TestResult {
    Ok(registry.commit_step_at(through, 0)?)
}

fn admit_head(
    host: &LocalScheduledAdmissionHostV1,
    store: &mut MemoryStore,
    registry: &mut PluginRegistry,
    revisions: PipelineSecurityRevisionsV1,
    timeline: TimelineId,
) -> TestResult {
    let head = store.logical_head(timeline)?;
    host.admit(registry, store, revisions, head, 0)?;
    Ok(())
}

fn restore(
    store: &MemoryStore,
    registry: &mut PluginRegistry,
    timeline: TimelineId,
    through: Seq,
) -> TestResult {
    let range = SeqRange::bounded(Seq::from_u64(1), through);
    let events = store.read(timeline, range)?;
    let segment = TimelineHistorySegment::new(timeline, through);
    registry.restore_driver_state(&[segment], &events)?;
    Ok(())
}

fn factual_history(
    store: &mut MemoryStore,
    gate: &Arc<ErasureContainmentGateV1>,
    names: &Arc<AtomicBool>,
) -> TestResult<(TimelineId, FactualHeadV1)> {
    let mut registry = registry(gate, names)?;
    let root = seeded_root(store)?;
    run_pass(store, &mut registry, root)?;
    let cut = run_pass(store, &mut registry, root)?;
    Ok((root, cut))
}

fn seeded_root(store: &mut MemoryStore) -> TestResult<TimelineId> {
    let root = store.create_timeline("factual")?.id();
    let input = EventDraft::new(
        EntityId::from_ulid(Ulid::from(20_u128)),
        Kind::new(INPUT_EVENT),
        CanonicalBytes::from_static(b"input"),
    );
    store.append(root, &[input])?;
    Ok(root)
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

fn intervention(effective_tick: u64) -> InterventionV1 {
    InterventionV1 {
        intervention_id: [1; 16],
        target_schema_id: factual_event_schema_id(ALPHA_EVENT),
        target_entity_id: "body".to_owned(),
        target_field: TARGET_FIELD.to_owned(),
        operation: InterventionOperationV1::AssignValue,
        value_digest: intervention_value_digest_v1(VALUE_MICRO),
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

struct Inputs {
    plan: CounterfactualPlanV1,
    profile: ExecutionProfileV1,
    snapshot: TrustPolicySnapshotV1,
    claim: ReplayClaimEvaluationV1,
}

struct AllPresent;

impl CounterfactualFrozenArtifactsV1 for AllPresent {
    fn availability(&self, _: &FrozenArtifactDescriptorV1) -> FrozenArtifactAvailabilityV1 {
        FrozenArtifactAvailabilityV1::Present
    }
}

struct Decides(InterventionDecisionV1);

impl CounterfactualInterventionAuthorityV1 for Decides {
    fn decide(&self, _: &InterventionV1) -> InterventionDecisionV1 {
        self.0
    }
}

static ALLOW: Decides = Decides(InterventionDecisionV1::Authorized);
static DENY: Decides = Decides(InterventionDecisionV1::Unauthorized);

fn execution_profile() -> TestResult<ExecutionProfileV1> {
    Ok(ExecutionProfileV1::from_canonical_cbor(
        &draft_execution_profile_bytes_v1("deterministic-local-v1")?,
    )?)
}

fn trust_snapshot() -> TestResult<TrustPolicySnapshotV1> {
    Ok(TrustPolicySnapshotV1::from_canonical_cbor(
        &draft_trust_policy_snapshot_bytes_v1()?,
    )?)
}

fn plan_for(
    root: TimelineId,
    cut: FactualHeadV1,
    offset: u64,
    policy: UnknownEdgePolicyV1,
) -> TestResult<Inputs> {
    let profile = execution_profile()?;
    let snapshot = trust_snapshot()?;
    let plan = sealed_plan((root, cut, offset, policy), &profile, &snapshot)?;
    Ok(Inputs {
        plan,
        profile,
        snapshot,
        claim: exact_evaluation()?,
    })
}

fn sealed_plan(
    (root, cut, offset, policy): (TimelineId, FactualHeadV1, u64, UnknownEdgePolicyV1),
    profile: &ExecutionProfileV1,
    snapshot: &TrustPolicySnapshotV1,
) -> TestResult<CounterfactualPlanV1> {
    let first_tick = cut.tick + 1;
    let mut plan = CounterfactualPlanV1 {
        plan_id: [1; 16],
        room_id: ROOM_ID.to_owned(),
        room_digest: ROOM_DIGEST,
        parent_timeline_id: root.inner().to_bytes(),
        parent_cut_seq: cut.last_seq.as_u64(),
        parent_cut_tick: cut.tick,
        parent_cut_digest: [4; 32],
        first_tick,
        horizon_tick: first_tick + HORIZON_SPAN,
        interventions: vec![intervention(first_tick + offset)],
        exogenous_descriptors: Vec::new(),
        fixed_policy_descriptors: Vec::new(),
        classification_bundle_digest: *factual_classification_bundle_digest().as_bytes(),
        unknown_edge_policy: policy,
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

impl Inputs {
    fn request(&self, fork: TimelineId) -> CounterfactualAdmissionRequestV1<'_> {
        CounterfactualAdmissionRequestV1 {
            plan: &self.plan,
            fork,
            fork_append_authority: CounterfactualForkAppendAuthorityV1::ClassifiedAdmission,
            execution_profile: &self.profile,
            trust_policy: &self.snapshot,
            preflight: CounterfactualHostPreflightV1 {
                room_id: ROOM_ID,
                room_digest: ROOM_DIGEST,
                plugin_composition_digest: COMPOSITION_DIGEST,
                frozen_artifacts: &AllPresent,
                replay_claim: &self.claim,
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

    fn execution(
        &self,
        fork: TimelineId,
        authority: &'static Decides,
    ) -> MemberExecutionV1<'_, Decides> {
        MemberExecutionV1::new(self.request(fork), authority, BOUNDS, RESULT_ID, EVALUATOR)
    }
}

/// The value bytes the lab's host holds for every digest.
#[derive(Clone, Copy)]
enum Held {
    /// The bytes of [`VALUE_MICRO`].
    Assigned,
    Nothing,
    /// The canonical bytes of another value.
    Other,
    /// One byte more than the largest accepted value.
    Oversize,
}

impl CounterfactualInterventionValueReadPortV1 for Held {
    fn value_bytes(&self, _: &[u8; 32]) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(match self {
            Self::Assigned => Some(intervention_value_cbor_v1(VALUE_MICRO)),
            Self::Nothing => None,
            Self::Other => Some(intervention_value_cbor_v1(-1)),
            Self::Oversize => Some(vec![0; MAX_INTERVENTION_VALUE_BYTES_V1 + 1]),
        })
    }
}

struct Lab {
    values: Held,
    host: ErasureExecutionHostV1,
    registry: PluginRegistry,
    fork: TimelineId,
    gate: Arc<ForkConsentGateV1>,
}

impl Lab {
    fn lend<T>(
        &mut self,
        operation: impl FnOnce(&mut dyn CounterfactualHostPortsV1, &mut PluginRegistry) -> T,
    ) -> TestResult<T> {
        let fork = self.fork;
        let registry = &mut self.registry;
        let mut sender = self.host.command_sender()?;
        Ok(sender.with_counterfactual_store(fork, |ports| operation(ports, registry))?)
    }
}

fn host(mut store: MemoryStore) -> TestResult<ErasureExecutionHostV1> {
    ErasureInventoryPersistencePortV1::init_erasure_store_identity(
        &mut store,
        Hash::from_bytes(STORE_IDENTITY),
    )?;
    Ok(
        ErasureExecutionHostV1::recover_memory_fixture_with_authority(
            store,
            &ErasureCoordinatorCompositionV1::closed(),
            ErasureRecoveryLimitsV1::compiled_maximum(),
        )?,
    )
}

fn fork_runtime(
    store: &mut MemoryStore,
    gate: &Arc<ErasureContainmentGateV1>,
    names: &Arc<AtomicBool>,
    (root, cut): (TimelineId, FactualHeadV1),
) -> TestResult<(PluginRegistry, TimelineId)> {
    let mut runtime = registry(gate, names)?;
    restore(store, &mut runtime, root, cut.last_seq)?;
    let fork = runtime.fork_restored_timeline(store, root, cut.last_seq, "fork")?;
    Ok((runtime, fork.id()))
}

struct ParentHistory {
    store: MemoryStore,
    gate: Arc<ErasureContainmentGateV1>,
    root: TimelineId,
    cut: FactualHeadV1,
}

fn parent_history(names: &Arc<AtomicBool>) -> TestResult<ParentHistory> {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let (root, cut) = factual_history(&mut store, &gate, names)?;
    Ok(ParentHistory {
        store,
        gate,
        root,
        cut,
    })
}

fn fork_lab(
    mut parent: ParentHistory,
    names: &Arc<AtomicBool>,
    with_delta: bool,
) -> TestResult<Lab> {
    let at = (parent.root, parent.cut);
    let (mut runtime, fork) = fork_runtime(&mut parent.store, &parent.gate, names, at)?;
    if with_delta {
        register(&mut runtime, &DELTA, names)?;
    }
    lab_over(parent.store, runtime, fork)
}

/// The lab over a store whose Fork `runtime` is restored for.
fn lab_over(store: MemoryStore, runtime: PluginRegistry, fork: TimelineId) -> TestResult<Lab> {
    let actor = EntityId::from_ulid(Ulid::from(ENTITY));
    let consent = Arc::new(ForkConsentGateV1::new(actor, []));
    let registry = runtime.with_consent_gate(Arc::<ForkConsentGateV1>::clone(&consent));
    Ok(Lab {
        values: Held::Assigned,
        host: host(store)?,
        registry,
        fork,
        gate: consent,
    })
}

fn build(
    offset: u64,
    policy: UnknownEdgePolicyV1,
    with_delta: bool,
) -> TestResult<(Inputs, Lab, Arc<AtomicBool>)> {
    let names = Arc::new(AtomicBool::new(true));
    let parent = parent_history(&names)?;
    let inputs = plan_for(parent.root, parent.cut, offset, policy)?;
    let lab = fork_lab(parent, &names, with_delta)?;
    Ok((inputs, lab, names))
}

fn standard() -> TestResult<(Inputs, Lab)> {
    let (inputs, lab, _) = build(0, UnknownEdgePolicyV1::Reject, false)?;
    Ok((inputs, lab))
}

fn settled<T>(result: Result<T, StepFailureV1>) -> TestResult<T> {
    result.map_err(|failure| format!("{failure:?}").into())
}

fn declare(
    lab: &mut Lab,
    run: &MemberExecutionV1<'_, Decides>,
) -> TestResult<Result<DeclaredGenerationV1, StepFailureV1>> {
    let values = lab.values;
    let abandoned = AtomicBool::new(false);
    lab.lend(|ports, registry| run.declare(&*ports, registry, &values, &abandoned))
}

fn publish(
    lab: &mut Lab,
    run: &MemberExecutionV1<'_, Decides>,
    declared: &DeclaredGenerationV1,
) -> TestResult<Result<(), StepFailureV1>> {
    lab.lend(|ports, _| run.publish(ports, declared))
}

fn admit(
    lab: &mut Lab,
    run: &MemberExecutionV1<'_, Decides>,
    declared: &DeclaredGenerationV1,
) -> TestResult<Result<CounterfactualGenerationReceiptV1, StepFailureV1>> {
    let values = lab.values;
    lab.lend(|ports, registry| run.admit(ports, registry, declared, &values))
}

fn suffix(
    lab: &mut Lab,
    run: &MemberExecutionV1<'_, Decides>,
    receipt: CounterfactualGenerationReceiptV1,
) -> TestResult<Result<SuffixProgressV1, StepFailureV1>> {
    let values = lab.values;
    lab.lend(|ports, registry| {
        let mut kept = CounterfactualSuffixKeptV1::default();
        run.suffix_step(
            ports,
            registry,
            receipt,
            NonZeroU64::MIN,
            &values,
            &mut kept,
        )
    })
}

fn step(
    lab: &mut Lab,
    run: &MemberExecutionV1<'_, Decides>,
    receipt: CounterfactualGenerationReceiptV1,
) -> TestResult<SuffixProgressV1> {
    settled(suffix(lab, run, receipt)?)
}

struct Admitted {
    declared: DeclaredGenerationV1,
    receipt: CounterfactualGenerationReceiptV1,
}

fn declare_settled(
    lab: &mut Lab,
    run: &MemberExecutionV1<'_, Decides>,
) -> TestResult<DeclaredGenerationV1> {
    settled(declare(lab, run)?)
}

fn publish_settled(
    lab: &mut Lab,
    run: &MemberExecutionV1<'_, Decides>,
    declared: &DeclaredGenerationV1,
) -> TestResult {
    settled(publish(lab, run, declared)?)
}

fn admit_settled(
    lab: &mut Lab,
    run: &MemberExecutionV1<'_, Decides>,
    declared: &DeclaredGenerationV1,
) -> TestResult<CounterfactualGenerationReceiptV1> {
    settled(admit(lab, run, declared)?)
}

fn admit_all(lab: &mut Lab, run: &MemberExecutionV1<'_, Decides>) -> TestResult<Admitted> {
    let declared = declare_settled(lab, run)?;
    publish_settled(lab, run, &declared)?;
    let receipt = admit_settled(lab, run, &declared)?;
    Ok(Admitted { declared, receipt })
}

fn finish(
    lab: &mut Lab,
    run: &MemberExecutionV1<'_, Decides>,
    receipt: CounterfactualGenerationReceiptV1,
) -> TestResult {
    paused_through(&step(lab, run, receipt)?)?;
    sealed(step(lab, run, receipt)?)?;
    Ok(())
}

fn verify(
    lab: &mut Lab,
    run: &MemberExecutionV1<'_, Decides>,
) -> TestResult<Result<(), StepFailureV1>> {
    let mut progress = RecordedGraphProgressV1::default();
    let checked = lab.lend(|ports, _| run.verify_recorded_graph(&*ports, &mut progress))?;
    Ok(checked.map(|finished| assert!(finished)))
}

/// The most calls a check of one row a call takes in these tests.
const MAX_CHECK_CALLS: usize = 1_000;

struct FailingReads(CounterfactualStoreErrorV1);

impl CounterfactualDependencyReadPortV1 for FailingReads {
    fn read_sealed_prefix(
        &self,
        _: pos_core::TimelineId,
        _: u64,
        _: &[pos_core::Hash],
    ) -> Result<Option<pos_core::SealedPrefixV1>, CounterfactualStoreErrorV1> {
        Err(self.0)
    }

    fn read_dependency_nodes(
        &self,
        _: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyNodeRecordV1>, CounterfactualStoreErrorV1> {
        Err(self.0)
    }

    fn read_dependency_edges(
        &self,
        _: &DependencyPageRequestV1,
    ) -> Result<DependencyPageV1<DependencyEdgeRecordV1>, CounterfactualStoreErrorV1> {
        Err(self.0)
    }

    fn count_dependency_edges(
        &self,
        _: pos_core::DependencyReadScopeV1,
    ) -> Result<u64, CounterfactualStoreErrorV1> {
        Err(self.0)
    }
}

fn paused_through(progress: &SuffixProgressV1) -> TestResult<u64> {
    match progress {
        SuffixProgressV1::Paused(resume) => Ok(resume.committed_through_tick),
        other => Err(format!("the suffix did not pause: {other:?}").into()),
    }
}

fn sealed(progress: SuffixProgressV1) -> TestResult<Box<CounterfactualSuffixRunV1>> {
    match progress {
        SuffixProgressV1::Completed(run) => Ok(run),
        other => Err(format!("the suffix did not seal a completed result: {other:?}").into()),
    }
}

fn failed(progress: SuffixProgressV1) -> TestResult<Box<FailedSuffixV1>> {
    match progress {
        SuffixProgressV1::Failed(failed) => Ok(failed),
        other => Err(format!("the suffix did not fail: {other:?}").into()),
    }
}

fn terminal(code: FailureCodeV1) -> StepFailureV1 {
    StepFailureV1::Terminal(FailureAnswerV1::code(code))
}

#[test]
fn a_member_runs_from_declaration_to_the_horizon() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &run)?;
    let plan = &inputs.plan;
    let frontier = &admitted.declared.derivation.frontier;
    assert_eq!(frontier.global_frontier_tick, plan.first_tick);
    let facts = CounterfactualFactsV1 {
        plan_digest: Hash::from_bytes(plan.plan_digest),
        dependency_graph_digest: Hash::from_bytes(frontier.dependency_graph_digest),
        trust_epoch: plan.trust_policy.epoch,
        revocation_epoch: REVOCATION_EPOCH,
        erasure_epoch: ERASURE_EPOCH,
    };
    assert_eq!(admitted.declared.facts, facts);
    let receipt = admitted.receipt;
    assert_eq!(
        receipt.generation(),
        ForkGenerationV1 {
            fork: lab.fork,
            generation: 1
        }
    );
    assert_eq!(receipt.first_tick(), plan.first_tick);
    assert_eq!(receipt.facts(), facts);
    let through = paused_through(&step(&mut lab, &run, receipt)?)?;
    assert_eq!(through, plan.first_tick + 1);
    let finished = sealed(step(&mut lab, &run, receipt)?)?;
    assert_eq!(finished.failure, None);
    assert_eq!(finished.checkpoints.len(), 3);
    Ok(())
}

/// Each way the held bytes are not the plan's value, with the code it ends
/// the member with.
fn rejected_values() -> [(Held, InterventionValueRejectionV1, FailureCodeV1); 3] {
    [
        (
            Held::Nothing,
            InterventionValueRejectionV1::Missing,
            FailureCodeV1::ArtifactMissing,
        ),
        (
            Held::Other,
            InterventionValueRejectionV1::DigestMismatch,
            FailureCodeV1::ArtifactUntrusted,
        ),
        (
            Held::Oversize,
            InterventionValueRejectionV1::OutOfBounds,
            FailureCodeV1::CounterfactualIncomplete,
        ),
    ]
}

#[test]
fn a_declaring_driver_receives_the_canonical_value_bytes() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    admit_all(&mut lab, &run)?;
    let fork = lab.fork;
    let events = lab.lend(|ports, _| {
        CounterfactualEventReadPortV1::read_bounded(
            &*ports,
            fork,
            SeqRange::all(),
            PREFIX_READ_BOUNDS,
        )
    })??;
    let written = events
        .iter()
        .rev()
        .find(|event| event.event_type.as_str() == ALPHA_EVENT)
        .ok_or("the admitted Tick writes the declaring Driver's Event")?;
    assert_eq!(written.payload.as_slice(), b"run\x1a\x00\x16\xe3\x60");
    Ok(())
}

#[test]
fn a_rejected_value_ends_admission_by_its_cause() -> TestResult {
    for (held, _, code) in rejected_values() {
        let (inputs, mut lab) = standard()?;
        let run = inputs.execution(lab.fork, &ALLOW);
        let declared = declare_settled(&mut lab, &run)?;
        publish_settled(&mut lab, &run, &declared)?;
        lab.values = held;
        assert_eq!(
            admit(&mut lab, &run, &declared)?.err(),
            Some(terminal(code))
        );
    }
    Ok(())
}

#[test]
fn a_rejected_value_seals_the_failed_result_by_its_cause() -> TestResult {
    for (held, rejection, code) in rejected_values() {
        let (inputs, mut lab) = standard()?;
        let run = inputs.execution(lab.fork, &ALLOW);
        let admitted = admit_all(&mut lab, &run)?;
        lab.values = held;
        let failed = failed(step(&mut lab, &run, admitted.receipt)?)?;
        assert_eq!(failed.failure, terminal(code));
        assert_eq!(
            failed.run.failure,
            Some(CounterfactualSuffixFailureV1::InterventionValueRejected(
                rejection
            ))
        );
        assert_failed_result(&failed, &inputs.plan)?;
    }
    Ok(())
}

#[test]
fn a_pending_commit_resolves_to_the_committed_receipt() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &run)?;
    let receipt = admitted.receipt;
    let pending = CounterfactualPendingCommitV1 {
        generation: receipt.generation(),
        invalidation_digest: receipt.invalidation_digest(),
    };
    let resolved = lab.lend(|ports, _| resolve_pending(ports, pending))?;
    assert_eq!(settled(resolved)?, receipt);
    Ok(())
}

#[test]
fn a_pending_commit_another_writer_beat_restarts_the_attempt() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &run)?;
    let pending = CounterfactualPendingCommitV1 {
        generation: admitted.receipt.generation(),
        invalidation_digest: Hash::from_bytes([9; 32]),
    };
    let resolved = lab.lend(|ports, _| resolve_pending(ports, pending))?;
    assert_eq!(
        resolved.err(),
        Some(restart(code_answer(FailureCodeV1::AppendConflict, true)))
    );
    Ok(())
}

#[test]
fn a_pending_commit_without_a_receipt_restarts_the_attempt() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let declared = settled(declare(&mut lab, &run)?)?;
    settled(publish(&mut lab, &run, &declared)?)?;
    let pending = CounterfactualPendingCommitV1 {
        generation: first_generation(lab.fork),
        invalidation_digest: Hash::from_bytes([9; 32]),
    };
    let resolved = lab.lend(|ports, _| resolve_pending(ports, pending))?;
    assert_eq!(resolved.err(), Some(restart(TEMPORARILY_UNAVAILABLE)));
    Ok(())
}

#[test]
fn a_gate_that_refuses_the_drafts_ends_the_dry_run_incomplete() -> TestResult {
    let (inputs, mut lab) = standard()?;
    lab.gate.set_standing(false);
    let run = inputs.execution(lab.fork, &ALLOW);
    assert_eq!(
        declare(&mut lab, &run)?.err(),
        Some(terminal(FailureCodeV1::CounterfactualIncomplete))
    );
    Ok(())
}

#[test]
fn an_abandoned_dry_run_stages_no_tick() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let values = lab.values;
    let abandoned = AtomicBool::new(true);
    let declared =
        lab.lend(|ports, registry| run.declare(&*ports, registry, &values, &abandoned))?;
    assert_eq!(
        declared.err(),
        Some(StepFailureV1::from(
            CounterfactualAdmissionErrorV1::PluginFailure
        ))
    );
    Ok(())
}

#[test]
fn an_uninventoried_fork_fails_closed_and_retries() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let real = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &real)?;
    let run = inputs.execution(TimelineId::new(), &ALLOW);
    let unavailable = Some(retry(TEMPORARILY_UNAVAILABLE));
    assert_eq!(declare(&mut lab, &run)?.err(), unavailable);
    assert_eq!(
        admit(&mut lab, &run, &admitted.declared)?.err(),
        unavailable
    );
    assert_eq!(suffix(&mut lab, &run, admitted.receipt)?.err(), unavailable);
    Ok(())
}

#[test]
fn publishing_for_a_missing_fork_is_not_found() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let real = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &real)?;
    let run = inputs.execution(TimelineId::new(), &ALLOW);
    assert_eq!(
        publish(&mut lab, &run, &admitted.declared)?.err(),
        Some(StepFailureV1::Terminal(
            FailureAnswerV1::InputDeletedIfErased
        ))
    );
    Ok(())
}

#[test]
fn an_uninventoried_parent_prefix_fails_closed_and_retries() -> TestResult {
    let (mut inputs, mut lab) = standard()?;
    inputs.plan.parent_timeline_id = TimelineId::new().inner().to_bytes();
    let run = inputs.execution(lab.fork, &ALLOW);
    assert_eq!(
        declare(&mut lab, &run)?.err(),
        Some(retry(TEMPORARILY_UNAVAILABLE))
    );
    Ok(())
}

#[test]
fn graph_bounds_below_the_prefix_end_the_dry_run_incomplete() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let tight = DependencyGraphBoundsV1 {
        max_nodes: 1,
        max_edges: 1,
    };
    let run = MemberExecutionV1::new(
        inputs.request(lab.fork),
        &ALLOW,
        tight,
        RESULT_ID,
        EVALUATOR,
    );
    assert_eq!(
        declare(&mut lab, &run)?.err(),
        Some(terminal(FailureCodeV1::CounterfactualIncomplete))
    );
    Ok(())
}

#[test]
fn an_unauthorized_intervention_ends_admission() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &DENY);
    let declared = settled(declare(&mut lab, &run)?)?;
    settled(publish(&mut lab, &run, &declared)?)?;
    assert_eq!(
        admit(&mut lab, &run, &declared)?.err(),
        Some(terminal(FailureCodeV1::Unauthorized))
    );
    Ok(())
}

#[test]
fn a_zero_result_identity_is_an_internal_failure() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &run)?;
    let blank =
        MemberExecutionV1::new(inputs.request(lab.fork), &ALLOW, BOUNDS, [0; 16], EVALUATOR);
    assert_eq!(
        suffix(&mut lab, &blank, admitted.receipt)?.err(),
        Some(StepFailureV1::Terminal(INTERNAL))
    );
    Ok(())
}

fn assert_failed_result(failed: &FailedSuffixV1, plan: &CounterfactualPlanV1) -> TestResult {
    let result = &failed.result;
    let next_tick = plan.first_tick + 1;
    assert_eq!(result.committed_through_tick, Some(plan.first_tick));
    assert_eq!(result.terminal_state, CounterfactualTerminalStateV1::Failed);
    assert_eq!(
        result.terminal_error.as_ref().map(|error| error.tick),
        Some(next_tick)
    );
    assert_eq!(result.result_id, RESULT_ID);
    assert_eq!(result.plan_digest, plan.plan_digest);
    assert_eq!(result.evaluator_identity_digest, EVALUATOR);
    assert_eq!(result.checkpoints.len(), 1);
    assert_eq!(failed.run.checkpoints.len(), 1);
    assert_eq!(result.digest()?, result.result_digest);
    assert_eq!(result.to_canonical_cbor()?, failed.run.result);
    Ok(())
}

#[test]
fn a_gate_that_refuses_a_suffix_tick_seals_the_failed_result() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &run)?;
    lab.gate.set_standing(false);
    let failed = failed(step(&mut lab, &run, admitted.receipt)?)?;
    assert_eq!(failed.failure, StepFailureV1::Terminal(INCOMPLETE));
    assert_eq!(
        failed.run.failure,
        Some(CounterfactualSuffixFailureV1::PluginFailure)
    );
    assert_failed_result(&failed, &inputs.plan)
}

fn sealed_run(failure: Option<CounterfactualSuffixFailureV1>) -> CounterfactualSuffixRunV1 {
    CounterfactualSuffixRunV1 {
        checkpoints: Vec::new(),
        result: vec![0],
        failure,
    }
}

#[test]
fn an_undecodable_failed_result_is_an_internal_failure() {
    let run = sealed_run(Some(CounterfactualSuffixFailureV1::PluginFailure));
    let progress = suffix_progress(CounterfactualSuffixStepV1::Sealed(run));
    assert_eq!(progress.err(), Some(StepFailureV1::Terminal(INTERNAL)));
}

#[test]
fn a_sealed_result_without_a_failure_completes_the_run() {
    let step = CounterfactualSuffixStepV1::Sealed(sealed_run(None));
    assert_eq!(
        suffix_progress(step).ok(),
        Some(SuffixProgressV1::Completed(Box::new(sealed_run(None))))
    );
}

#[test]
fn a_fallback_declaration_starts_at_the_plan_first_tick() -> TestResult {
    let (inputs, mut lab, _) = build(1, UnknownEdgePolicyV1::FullSuffixFromCut, true)?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let declared = settled(declare(&mut lab, &run)?)?;
    let frontier = &declared.derivation.frontier;
    assert_eq!(frontier.global_frontier_tick, inputs.plan.first_tick);
    assert_eq!(
        declared.facts.dependency_graph_digest,
        Hash::from_bytes(frontier.dependency_graph_digest)
    );
    Ok(())
}

#[test]
fn an_intervention_no_driver_names_ends_the_dry_run_incomplete() -> TestResult {
    let (inputs, mut lab, names) = build(0, UnknownEdgePolicyV1::Reject, false)?;
    names.store(false, Ordering::SeqCst);
    let run = inputs.execution(lab.fork, &ALLOW);
    assert_eq!(
        declare(&mut lab, &run)?.err(),
        Some(terminal(FailureCodeV1::CounterfactualIncomplete))
    );
    Ok(())
}

fn plan_with(
    policy: UnknownEdgePolicyV1,
    first_tick: u64,
    effective_ticks: &[u64],
) -> CounterfactualPlanV1 {
    CounterfactualPlanV1 {
        plan_id: [1; 16],
        room_id: String::new(),
        room_digest: [0; 32],
        parent_timeline_id: [0; 16],
        parent_cut_seq: 0,
        parent_cut_tick: 0,
        parent_cut_digest: [0; 32],
        first_tick,
        horizon_tick: first_tick,
        interventions: effective_ticks.iter().copied().map(intervention).collect(),
        exogenous_descriptors: Vec::new(),
        fixed_policy_descriptors: Vec::new(),
        classification_bundle_digest: [0; 32],
        unknown_edge_policy: policy,
        execution_profile: PlanExecutionProfileRefV1 {
            profile_id: String::new(),
            semantic_version: String::new(),
            profile_digest: [0; 32],
        },
        trust_policy: PlanTrustPolicyRefV1 {
            policy_id: String::new(),
            epoch: 0,
            snapshot_digest: [0; 32],
        },
        plugin_composition_digest: [0; 32],
        scheduler_digest: [0; 32],
        numeric_profile_digest: [0; 32],
        budget_digest: [0; 32],
        failure_policy_digest: [0; 32],
        replay_claim: ReplayClaimV1::Exact,
        previous_plan_digest: None,
        plan_digest: [0; 32],
    }
}

#[test]
fn the_reject_policy_declares_from_the_earliest_intervention() {
    let plan = plan_with(UnknownEdgePolicyV1::Reject, 3, &[6, 5]);
    assert_eq!(candidate_ticks(&plan), vec![5]);
}

#[test]
fn the_fallback_policy_also_declares_from_the_plan_first_tick() {
    let plan = plan_with(UnknownEdgePolicyV1::FullSuffixFromCut, 3, &[6, 5]);
    assert_eq!(candidate_ticks(&plan), vec![5, 3]);
}

#[test]
fn the_fallback_policy_declares_once_when_both_ticks_agree() {
    let plan = plan_with(UnknownEdgePolicyV1::FullSuffixFromCut, 5, &[5]);
    assert_eq!(candidate_ticks(&plan), vec![5]);
}

fn entity(value: u128) -> EntityId {
    EntityId::from_ulid(Ulid::from(value))
}

fn authorize(gate: &ForkConsentGateV1, subject: EntityId) -> Result<(), ConsentError> {
    gate.authorize_event(TimelineId::new(), subject, &Kind::new("agent.event"), 0, 0)
}

#[test]
fn the_gate_permits_a_listed_entity_while_the_consents_stand() {
    let gate = ForkConsentGateV1::new(entity(1), []);
    assert_eq!(authorize(&gate, entity(1)), Ok(()));
}

#[test]
fn the_gate_permits_only_area_signals_about_another_participant() {
    let gate = ForkConsentGateV1::new(entity(1), [entity(2)]);
    let draft = |subject: EntityId, event_type: &str| {
        gate.authorize_event(TimelineId::new(), subject, &Kind::new(event_type), 0, 0)
    };
    for area in SocietyArea::all() {
        assert_eq!(draft(entity(2), area.event_type()), Ok(()));
        let unlisted = draft(entity(3), area.event_type());
        assert_eq!(unlisted, Err(ConsentError::NoConsent));
    }
    for other in ["society.signal", "agent.event"] {
        assert_eq!(draft(entity(2), other), Err(ConsentError::NoConsent));
        assert_eq!(draft(entity(1), other), Ok(()));
    }
}

#[test]
fn the_gate_refuses_an_entity_it_does_not_list() {
    let gate = ForkConsentGateV1::new(entity(1), []);
    assert_eq!(authorize(&gate, entity(2)), Err(ConsentError::NoConsent));
}

#[test]
fn the_gate_refuses_every_draft_once_a_consent_is_gone() {
    let gate = ForkConsentGateV1::new(entity(1), []);
    gate.set_standing(false);
    assert_eq!(authorize(&gate, entity(1)), Err(ConsentError::Revoked));
    gate.set_standing(true);
    assert_eq!(authorize(&gate, entity(1)), Ok(()));
}

#[test]
fn the_gate_never_issues_a_capability_token() {
    let gate = ForkConsentGateV1::new(entity(1), []);
    let issued = gate.check_consent(
        TimelineId::new(),
        entity(1),
        &Kind::new("agent.event"),
        0,
        0,
    );
    assert_eq!(issued.err(), Some(ConsentError::NoConsent));
}

fn retry(then: FailureAnswerV1) -> StepFailureV1 {
    StepFailureV1::Retry { then }
}

fn restart(then: FailureAnswerV1) -> StepFailureV1 {
    StepFailureV1::Restart { then }
}

fn code_answer(code: FailureCodeV1, retryable: bool) -> FailureAnswerV1 {
    FailureAnswerV1::Code { code, retryable }
}

fn conflict(cause: InvalidationConflictV1) -> CounterfactualAdmissionErrorV1 {
    CounterfactualAdmissionErrorV1::InvalidationConflict(cause)
}

fn edge_gap() -> UnknownEdgeCoordinateV1 {
    UnknownEdgeCoordinateV1 {
        consumer: DependencyNodeV1 {
            tick: 1,
            scheduler_position: 1,
            owner_id: "owner".to_owned(),
            output_ordinal: 0,
            schema_id: 1,
            artifact_digest: [1; 32],
        },
        missing_source_digest: None,
    }
}

fn pending() -> CounterfactualPendingCommitV1 {
    CounterfactualPendingCommitV1 {
        generation: first_generation(TimelineId::from_ulid(Ulid::from(1_u128))),
        invalidation_digest: Hash::from_bytes([3; 32]),
    }
}

fn assert_all<E>(cases: Vec<(E, StepFailureV1)>)
where
    StepFailureV1: From<E>,
{
    for (error, expected) in cases {
        assert_eq!(StepFailureV1::from(error), expected);
    }
}

#[test]
fn store_errors_map_to_their_dispositions() {
    use CounterfactualStoreErrorV1 as Store;
    let unavailable = retry(TEMPORARILY_UNAVAILABLE);
    assert_all(vec![
        (Store::StorageFailure, unavailable),
        (Store::OutcomeUnknown, unavailable),
        (Store::ModeBindingStale, StepFailureV1::StaleStop),
        (
            Store::ForkNotFound,
            StepFailureV1::Terminal(FailureAnswerV1::InputDeletedIfErased),
        ),
        (Store::CorruptState, StepFailureV1::Terminal(INTERNAL)),
        (Store::InvalidEncoding, StepFailureV1::Terminal(INTERNAL)),
    ]);
}

#[test]
fn core_errors_map_to_their_dispositions() {
    assert_all(vec![
        (
            CoreError::TimelineNotFound(TimelineId::new()),
            StepFailureV1::Terminal(FailureAnswerV1::InputDeletedIfErased),
        ),
        (
            CoreError::ErasureAccessFrozen,
            terminal(FailureCodeV1::InputDeleted),
        ),
        (
            CoreError::Storage("down".to_owned()),
            retry(TEMPORARILY_UNAVAILABLE),
        ),
        (
            CoreError::StorageOutcomeUnknown("unknown".to_owned()),
            retry(TEMPORARILY_UNAVAILABLE),
        ),
        (
            CoreError::ErasureContainmentUnavailable,
            retry(TEMPORARILY_UNAVAILABLE),
        ),
        (CoreError::ModeBindingStale, StepFailureV1::StaleStop),
        (
            CoreError::IdGenerationOverflow,
            StepFailureV1::Terminal(INTERNAL),
        ),
    ]);
}

#[test]
fn core_read_bound_errors_end_the_member_incomplete() {
    let incomplete = terminal(FailureCodeV1::CounterfactualIncomplete);
    assert_all(vec![
        (CoreError::PayloadTooLarge { size: 1 }, incomplete),
        (
            CoreError::EventMetadataTooLarge {
                field: "event_type",
                size: 1,
            },
            incomplete,
        ),
        (CoreError::ReadBytesTooLarge { size: 1 }, incomplete),
        (
            CoreError::ReadTimeTooLarge { elapsed_micros: 1 },
            incomplete,
        ),
        (CoreError::ForkDepthTooLarge { depth: 1 }, incomplete),
    ]);
}

#[test]
fn admission_errors_that_name_a_profile_or_artifact_map_to_their_codes() {
    use CounterfactualAdmissionErrorV1 as Admission;
    assert_all(vec![
        (
            Admission::IncompatibleExecutionProfile,
            terminal(FailureCodeV1::IncompatibleProfile),
        ),
        (
            Admission::TrustPolicyMismatch,
            terminal(FailureCodeV1::IncompatibleProfile),
        ),
        (
            Admission::PluginCompositionMismatch,
            terminal(FailureCodeV1::IncompatibleProfile),
        ),
        (
            Admission::FrozenArtifactMissing,
            terminal(FailureCodeV1::ArtifactMissing),
        ),
        (
            Admission::FrozenArtifactDigestMismatch,
            terminal(FailureCodeV1::ArtifactUntrusted),
        ),
        (
            Admission::ReplayClaimInsufficient,
            terminal(FailureCodeV1::ReplayClaimInsufficient),
        ),
        (
            Admission::InterventionValueRejected(InterventionValueRejectionV1::Missing),
            terminal(FailureCodeV1::ArtifactMissing),
        ),
        (
            Admission::InterventionValueRejected(InterventionValueRejectionV1::DigestMismatch),
            terminal(FailureCodeV1::ArtifactUntrusted),
        ),
    ]);
}

#[test]
fn admission_errors_that_name_an_authority_or_a_gap_map_to_their_codes() {
    use CounterfactualAdmissionErrorV1 as Admission;
    assert_all(vec![
        (
            Admission::UnauthorizedIntervention,
            terminal(FailureCodeV1::Unauthorized),
        ),
        (
            Admission::ConsentInvalid,
            terminal(FailureCodeV1::ConsentInvalid),
        ),
        (
            Admission::DependencyGraphIncomplete(edge_gap()),
            terminal(FailureCodeV1::DependencyGraphIncomplete),
        ),
        (
            Admission::ParentCutNotFound,
            StepFailureV1::Terminal(FailureAnswerV1::InputDeletedIfErased),
        ),
    ]);
}

#[test]
fn admission_errors_of_the_graph_and_the_stager_end_incomplete() {
    use CounterfactualAdmissionErrorV1 as Admission;
    let incomplete = terminal(FailureCodeV1::CounterfactualIncomplete);
    assert_all(vec![
        (Admission::UnknownDependencyEdge(edge_gap()), incomplete),
        (Admission::DependencyGraphInvalid, incomplete),
        (
            Admission::Frontier(FrontierArtifactErrorV1::InvalidEncoding),
            incomplete,
        ),
        (Admission::FrontierBindingMismatch, incomplete),
        (Admission::FrontierOutOfRange, incomplete),
        (
            Admission::Invalidation(FrontierArtifactErrorV1::InvalidEncoding),
            incomplete,
        ),
        (Admission::PluginFailure, incomplete),
        (
            Admission::InterventionValueRejected(InterventionValueRejectionV1::OutOfBounds),
            incomplete,
        ),
        (
            Admission::InterventionValueRejected(
                InterventionValueRejectionV1::UnsupportedOperation,
            ),
            incomplete,
        ),
        (
            Admission::StagedTickRejected(PipelineContractErrorV1::Incomplete),
            incomplete,
        ),
        (Admission::ReservedEventType, incomplete),
        (
            Admission::DependencyDeclarationRejected(
                CounterfactualDependencyErrorV1::InvalidEncoding,
            ),
            incomplete,
        ),
        (
            Admission::DriverDeclarationRejected(FactualDependencyErrorV1::UndeclarableInput),
            incomplete,
        ),
    ]);
}

#[test]
fn the_remaining_admission_errors_are_internal() {
    use CounterfactualAdmissionErrorV1 as Admission;
    let internal = StepFailureV1::Terminal(INTERNAL);
    assert_all(vec![
        (
            Admission::Plan(CounterfactualPlanContractErrorV1::FieldOutOfBounds),
            internal,
        ),
        (Admission::TargetNotIntervenable, internal),
        (Admission::RoomMismatch, internal),
        (
            Admission::ClassifiedProvenance(ClassifiedProvenanceErrorV1::Unauthenticated),
            internal,
        ),
    ]);
}

#[test]
fn admission_conflicts_restart_with_an_answer_by_cause() {
    use InvalidationConflictV1 as Conflict;
    let append = code_answer(FailureCodeV1::AppendConflict, true);
    assert_all(vec![
        (
            conflict(Conflict::ErasureEpoch),
            restart(code_answer(FailureCodeV1::InputDeleted, false)),
        ),
        (
            conflict(Conflict::TrustEpoch),
            restart(code_answer(FailureCodeV1::IncompatibleProfile, false)),
        ),
        (conflict(Conflict::LogicalHead), restart(append)),
        (conflict(Conflict::PlanDigest), restart(append)),
        (conflict(Conflict::PriorGeneration), restart(append)),
        (conflict(Conflict::RevocationEpoch), restart(append)),
    ]);
}

#[test]
fn a_changed_graph_digest_ends_admission_without_a_retry() {
    assert_all(vec![(
        conflict(InvalidationConflictV1::DependencyGraphDigest),
        terminal(FailureCodeV1::CounterfactualIncomplete),
    )]);
}

#[test]
fn an_unknown_commit_outcome_is_resolved_before_it_is_retried() {
    assert_all(vec![
        (
            CounterfactualAdmissionErrorV1::CommitOutcomeUnknown(pending()),
            StepFailureV1::ResolvePending {
                pending: pending(),
                then: TEMPORARILY_UNAVAILABLE,
            },
        ),
        (
            CounterfactualAdmissionErrorV1::Store(CounterfactualStoreErrorV1::ModeBindingStale),
            StepFailureV1::StaleStop,
        ),
    ]);
}

#[test]
fn a_boxed_admission_error_maps_like_the_error() {
    let boxed = Box::new(CounterfactualAdmissionErrorV1::ConsentInvalid);
    assert_eq!(
        StepFailureV1::from(boxed),
        terminal(FailureCodeV1::ConsentInvalid)
    );
}

#[test]
fn suffix_errors_map_to_their_dispositions() {
    use CounterfactualSuffixErrorV1 as Suffix;
    let internal = StepFailureV1::Terminal(INTERNAL);
    assert_all(vec![
        (
            Suffix::DeclaredObservationMismatch,
            terminal(FailureCodeV1::IncompatibleProfile),
        ),
        (
            Suffix::ParentCutNotFound,
            StepFailureV1::Terminal(FailureAnswerV1::InputDeletedIfErased),
        ),
        (
            Suffix::InvalidationConflict(InvalidationConflictV1::ErasureEpoch),
            terminal(FailureCodeV1::InputDeleted),
        ),
        (
            Suffix::InvalidationConflict(InvalidationConflictV1::TrustEpoch),
            terminal(FailureCodeV1::IncompatibleProfile),
        ),
        (
            Suffix::InvalidationConflict(InvalidationConflictV1::DependencyGraphDigest),
            terminal(FailureCodeV1::CounterfactualIncomplete),
        ),
        (
            Suffix::InvalidationConflict(InvalidationConflictV1::LogicalHead),
            StepFailureV1::Terminal(code_answer(FailureCodeV1::AppendConflict, true)),
        ),
        (
            Suffix::Store(CounterfactualStoreErrorV1::StorageFailure),
            retry(TEMPORARILY_UNAVAILABLE),
        ),
        (
            Suffix::Store(CounterfactualStoreErrorV1::ModeBindingStale),
            StepFailureV1::StaleStop,
        ),
        (Suffix::TickOutcomeUnknown, retry(TEMPORARILY_UNAVAILABLE)),
        (
            Suffix::Plan(CounterfactualPlanContractErrorV1::FieldOutOfBounds),
            internal,
        ),
        (Suffix::SuffixTooLong, internal),
        (Suffix::InvalidResultIdentity, internal),
        (Suffix::PlanMismatch, internal),
        (Suffix::RecoveryMismatch, internal),
        (Suffix::ArtifactEncoding, internal),
        (Suffix::CommittedHeadMismatch, internal),
        (
            Suffix::ClassifiedProvenance(ClassifiedProvenanceErrorV1::Unauthenticated),
            internal,
        ),
    ]);
}

#[test]
fn failed_suffix_ticks_map_to_their_dispositions() {
    use CounterfactualSuffixFailureV1 as Tick;
    let incomplete = terminal(FailureCodeV1::CounterfactualIncomplete);
    let cases = vec![
        (
            Tick::InvalidationConflict(InvalidationConflictV1::ErasureEpoch),
            terminal(FailureCodeV1::InputDeleted),
        ),
        (
            Tick::InvalidationConflict(InvalidationConflictV1::DependencyGraphDigest),
            incomplete,
        ),
        (
            Tick::DependencyGraphIncomplete(edge_gap()),
            terminal(FailureCodeV1::DependencyGraphIncomplete),
        ),
        (
            Tick::AtomicCommitFailed,
            retry(FailureAnswerV1::InputDeletedIfErased),
        ),
        (Tick::PluginFailure, incomplete),
        (
            Tick::StagedTickRejected(PipelineContractErrorV1::Incomplete),
            incomplete,
        ),
        (Tick::ReservedEventType, incomplete),
        (
            Tick::DependencyDeclarationRejected(CounterfactualDependencyErrorV1::InvalidEncoding),
            incomplete,
        ),
        (
            Tick::DriverDeclarationRejected(FactualDependencyErrorV1::UndeclarableInput),
            incomplete,
        ),
        (Tick::FrontierBindingMismatch, incomplete),
        (
            Tick::InterventionValueRejected(InterventionValueRejectionV1::Missing),
            terminal(FailureCodeV1::ArtifactMissing),
        ),
        (
            Tick::InterventionValueRejected(InterventionValueRejectionV1::DigestMismatch),
            terminal(FailureCodeV1::ArtifactUntrusted),
        ),
        (
            Tick::InterventionValueRejected(InterventionValueRejectionV1::OutOfBounds),
            incomplete,
        ),
        (
            Tick::InterventionValueRejected(InterventionValueRejectionV1::UnsupportedOperation),
            incomplete,
        ),
    ];
    for (failure, expected) in cases {
        assert_eq!(StepFailureV1::from(&failure), expected);
    }
}

type Tried = (Result<u64, StepFailureV1>, Vec<u64>);

fn tried(ticks: &[u64], outcomes: Vec<Result<Option<u64>, StepFailureV1>>) -> Tried {
    let mut outcomes = outcomes.into_iter();
    let mut seen = Vec::new();
    let result = first_declared(ticks, |tick| {
        seen.push(tick);
        outcomes.next().unwrap_or(Ok(None))
    });
    (result, seen)
}

#[test]
fn a_mismatched_declaration_moves_on_to_the_next_candidate() {
    let outcomes = vec![Ok(None), Ok(Some(7))];
    assert_eq!(tried(&[5, 3], outcomes), (Ok(7), vec![5, 3]));
}

#[test]
fn a_matched_declaration_ends_the_search() {
    assert_eq!(tried(&[5, 3], vec![Ok(Some(1))]), (Ok(1), vec![5]));
}

#[test]
fn a_permanent_mismatch_ends_the_member_incomplete() {
    let outcomes = vec![Ok(None), Ok(None)];
    assert_eq!(
        tried(&[5, 3], outcomes),
        (Err(StepFailureV1::Terminal(INCOMPLETE)), vec![5, 3])
    );
}

#[test]
fn any_other_failure_of_a_declaration_ends_the_search() {
    let unavailable = retry(TEMPORARILY_UNAVAILABLE);
    for failure in [unavailable, StepFailureV1::StaleStop] {
        let outcomes = vec![Err(failure), Ok(Some(7))];
        assert_eq!(tried(&[5, 3], outcomes), (Err(failure), vec![5]));
    }
}

#[test]
fn the_prefix_read_bounds_are_the_compiled_limits() {
    assert_eq!(PREFIX_READ_BOUNDS.max_payload_bytes(), 16 * 1024 * 1024);
    assert_eq!(PREFIX_READ_BOUNDS.max_total_bytes(), 64 * 1024 * 1024);
    assert_eq!(PREFIX_READ_BOUNDS.max_events(), 10_000);
    assert_eq!(
        PREFIX_READ_BOUNDS.max_event_type_bytes(),
        MAX_FORK_EVENT_TYPE_BYTES_V1
    );
    assert_eq!(PREFIX_READ_BOUNDS.max_fork_depth(), usize::MAX);
}

fn limited(max_payload: usize, max_events: usize, max_total: usize) -> EventReadBounds {
    EventReadBounds::new_with_total_bytes(
        max_payload,
        MAX_FORK_EVENT_TYPE_BYTES_V1,
        usize::MAX,
        max_events,
        max_total,
    )
}

fn prefix_length(
    lab: &mut Lab,
    plan: &CounterfactualPlanV1,
    bounds: EventReadBounds,
) -> TestResult<Result<usize, StepFailureV1>> {
    lab.lend(|ports, _| read_prefix(&*ports, plan, bounds).map(|events| events.len()))
}

#[test]
fn a_prefix_inside_the_bounds_is_read_whole() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let bounds = limited(1 << 20, 1 << 10, 1 << 20);
    let want = usize::try_from(inputs.plan.parent_cut_seq)?;
    assert_eq!(prefix_length(&mut lab, &inputs.plan, bounds)?, Ok(want));
    Ok(())
}

#[test]
fn a_prefix_over_any_bound_ends_the_member_incomplete() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let incomplete = Err(StepFailureV1::Terminal(INCOMPLETE));
    for bounds in [limited(1 << 20, 1, 1 << 20), limited(1, 1 << 10, 1 << 20)] {
        assert_eq!(prefix_length(&mut lab, &inputs.plan, bounds)?, incomplete);
    }
    assert_eq!(
        prefix_length(&mut lab, &inputs.plan, limited(1 << 20, 1 << 10, 1))?,
        incomplete
    );
    Ok(())
}

#[test]
fn the_recorded_graph_of_a_completed_run_has_the_published_digest() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &run)?;
    finish(&mut lab, &run, admitted.receipt)?;
    assert_eq!(verify(&mut lab, &run)?, Ok(()));
    Ok(())
}

#[test]
fn a_check_of_one_row_a_call_goes_on_from_the_part_it_read() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &run)?;
    finish(&mut lab, &run, admitted.receipt)?;
    let mut progress = RecordedGraphProgressV1 {
        step_rows: 1,
        ..RecordedGraphProgressV1::default()
    };
    for call in 1..=MAX_CHECK_CALLS {
        let checked = lab.lend(|ports, _| run.verify_recorded_graph(&*ports, &mut progress))?;
        if settled(checked)? {
            assert!(call > 1);
            return Ok(());
        }
        assert!(progress.open.is_some(), "call {call} kept nothing");
    }
    Err("the check did not finish".into())
}

#[test]
fn a_basis_that_moved_since_the_first_part_ends_incomplete() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &run)?;
    finish(&mut lab, &run, admitted.receipt)?;
    let first = settled(lab.lend(|ports, _| run.current_basis(&*ports))?)?;
    assert_eq!(
        lab.lend(|ports, _| run.unchanged_basis(&*ports, &first))?,
        Ok(())
    );
    let head = CounterfactualBasisV1 {
        fork_logical_head: first.fork_logical_head.next(),
        ..first
    };
    let generation = CounterfactualBasisV1 {
        generation: first.generation + 1,
        ..first
    };
    let digest = CounterfactualBasisV1 {
        facts: CounterfactualFactsV1 {
            dependency_graph_digest: Hash::from_bytes([0xee; 32]),
            ..first.facts
        },
        ..first
    };
    for moved in [head, generation, digest] {
        assert_eq!(
            lab.lend(|ports, _| run.unchanged_basis(&*ports, &moved))?,
            Err(terminal(FailureCodeV1::CounterfactualIncomplete))
        );
    }
    Ok(())
}

#[test]
fn a_recorded_graph_that_differs_from_the_published_digest_ends_incomplete() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &run)?;
    finish(&mut lab, &run, admitted.receipt)?;
    let other = Hash::from_bytes([0xee; 32]);
    let mut scan = RecordedGraphScanV1::new(MAX_GRAPH_SCAN_ROWS_V1);
    assert_eq!(
        lab.lend(|ports, _| run.verify_digest(&*ports, other, &mut scan))?,
        Err(terminal(FailureCodeV1::CounterfactualIncomplete))
    );
    Ok(())
}

#[test]
fn a_republished_digest_that_differs_from_the_recorded_graph_ends_incomplete() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &run)?;
    finish(&mut lab, &run, admitted.receipt)?;
    let facts = CounterfactualFactsV1 {
        dependency_graph_digest: Hash::from_bytes([0xee; 32]),
        ..admitted.declared.facts
    };
    let fork = lab.fork;
    let published = lab.lend(|ports, _| ports.publish_counterfactual_facts(fork, facts))?;
    assert!(published.is_ok());
    assert_eq!(
        verify(&mut lab, &run)?,
        Err(terminal(FailureCodeV1::CounterfactualIncomplete))
    );
    Ok(())
}

#[test]
fn a_fork_without_a_published_basis_cannot_verify_its_graph() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    assert_eq!(
        verify(&mut lab, &run)?,
        Err(StepFailureV1::Terminal(
            FailureAnswerV1::InputDeletedIfErased
        ))
    );
    Ok(())
}

#[test]
fn a_store_error_of_the_recorded_read_maps_like_any_store_error() -> TestResult {
    let (inputs, lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let cases = [
        (
            CounterfactualStoreErrorV1::StorageFailure,
            retry(TEMPORARILY_UNAVAILABLE),
        ),
        (
            CounterfactualStoreErrorV1::ModeBindingStale,
            StepFailureV1::StaleStop,
        ),
    ];
    for (error, expected) in cases {
        let ports = FailingReads(error);
        let mut scan = RecordedGraphScanV1::new(MAX_GRAPH_SCAN_ROWS_V1);
        assert_eq!(
            run.verify_digest(&ports, Hash::from_bytes([0; 32]), &mut scan),
            Err(expected)
        );
    }
    Ok(())
}

#[test]
fn any_other_error_of_the_recorded_read_ends_incomplete() {
    for error in [
        CounterfactualAdmissionErrorV1::DependencyGraphInvalid,
        CounterfactualAdmissionErrorV1::FrontierOutOfRange,
    ] {
        assert_eq!(
            recorded_read_failure(&error),
            terminal(FailureCodeV1::CounterfactualIncomplete)
        );
    }
}

const BETA_EVENT: &str = "agent.run.beta";
const GAMMA_EVENT: &str = "agent.run.gamma";

/// A Driver that reacts to the Events it subscribes to, naming the last one it
/// is forwarded. A `clock_reader` emits a second draft when that Event's wall
/// time is not the dry run's placeholder.
struct ReactingDriver {
    name: &'static str,
    event_type: &'static str,
    subscriptions: Vec<Kind>,
    clock_reader: bool,
}

impl ReactingDriver {
    fn output(&self, direct_inputs: Vec<DirectInputRefV1>) -> DeclaredOutputV1 {
        let draft = EventDraft::new(
            EntityId::from_ulid(Ulid::from(ENTITY)),
            Kind::new(self.event_type),
            CanonicalBytes::from_static(b"run"),
        );
        DeclaredOutputV1 {
            draft,
            direct_inputs,
        }
    }
}

impl Driver for ReactingDriver {
    fn name(&self) -> &'static str {
        self.name
    }

    fn event_subscriptions(&self) -> &[Kind] {
        &self.subscriptions
    }

    fn step(
        &mut self,
        _: TimelineId,
        observations: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        let last = observations.events().last();
        let named = last
            .map(|event| DirectInputRefV1::CommittedEvent { seq: event.seq })
            .into_iter()
            .collect();
        let stored = last.is_some_and(|event| event.wall_time != WallTime::from_micros(0));
        let mut outputs = vec![self.output(named)];
        if self.clock_reader && stored {
            outputs.push(self.output(Vec::new()));
        }
        Ok(StepOutput::declared(Vec::new(), outputs))
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

fn register_reacting(
    registry: &mut PluginRegistry,
    plugin: u128,
    driver: ReactingDriver,
) -> TestResult {
    let owner = TestPlugin {
        id: PluginId::from_ulid(Ulid::from(plugin)),
        name: driver.name,
        event_type: driver.event_type,
    };
    registry.register_generated(&owner, None, Some(Box::new(driver)))?;
    registry.compose_non_participant_drivers()?;
    Ok(())
}

/// Alpha reacts to the Intervention, beta to alpha and gamma to beta.
fn cascade_registry(
    gate: &Arc<ErasureContainmentGateV1>,
    names: &Arc<AtomicBool>,
    clock_reader: bool,
) -> TestResult<PluginRegistry> {
    let mut registry = registry(gate, names)?;
    let beta = ReactingDriver {
        name: "beta",
        event_type: BETA_EVENT,
        subscriptions: vec![Kind::new(ALPHA_EVENT)],
        clock_reader: false,
    };
    register_reacting(&mut registry, 0x6102, beta)?;
    let gamma = ReactingDriver {
        name: "gamma",
        event_type: GAMMA_EVENT,
        subscriptions: vec![Kind::new(BETA_EVENT)],
        clock_reader,
    };
    register_reacting(&mut registry, 0x6103, gamma)?;
    Ok(registry)
}

/// A store bound to `gate`, holding the seeded root.
fn gated_root(gate: &Arc<ErasureContainmentGateV1>) -> TestResult<(MemoryStore, TimelineId)> {
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::clone(gate))?;
    let root = seeded_root(&mut store)?;
    Ok((store, root))
}

fn cascade_history(names: &Arc<AtomicBool>, clock_reader: bool) -> TestResult<ParentHistory> {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let (mut store, root) = gated_root(&gate)?;
    let mut factual = cascade_registry(&gate, names, clock_reader)?;
    run_pass(&mut store, &mut factual, root)?;
    let cut = run_pass(&mut store, &mut factual, root)?;
    Ok(ParentHistory {
        store,
        gate,
        root,
        cut,
    })
}

/// The cascade registry restored at the cut, with the Fork it created there.
fn cascade_runtime(
    parent: &mut ParentHistory,
    names: &Arc<AtomicBool>,
    clock_reader: bool,
) -> TestResult<(PluginRegistry, TimelineId)> {
    let mut runtime = cascade_registry(&parent.gate, names, clock_reader)?;
    let (root, through) = (parent.root, parent.cut.last_seq);
    restore(&parent.store, &mut runtime, root, through)?;
    let fork = runtime.fork_restored_timeline(&mut parent.store, root, through, "fork")?;
    Ok((runtime, fork.id()))
}

fn cascade_lab(clock_reader: bool) -> TestResult<(Inputs, Lab)> {
    let names = Arc::new(AtomicBool::new(true));
    let mut parent = cascade_history(&names, clock_reader)?;
    let inputs = plan_for(parent.root, parent.cut, 0, UnknownEdgePolicyV1::Reject)?;
    let (runtime, fork) = cascade_runtime(&mut parent, &names, clock_reader)?;
    let lab = lab_over(parent.store, runtime, fork)?;
    Ok((inputs, lab))
}

/// Declare, admit and recompute the cascade, then check the recorded graph.
fn verify_cascade(clock_reader: bool) -> TestResult<Result<(), StepFailureV1>> {
    let (inputs, mut lab) = cascade_lab(clock_reader)?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &run)?;
    finish(&mut lab, &run, admitted.receipt)?;
    verify(&mut lab, &run)
}

#[test]
fn a_cascade_records_the_graph_the_dry_run_published() -> TestResult {
    assert_eq!(verify_cascade(false)?, Ok(()));
    Ok(())
}

#[test]
fn a_driver_that_reads_a_stored_wall_time_ends_the_member_incomplete() -> TestResult {
    assert_eq!(
        verify_cascade(true)?,
        Err(StepFailureV1::Terminal(INCOMPLETE))
    );
    Ok(())
}

#[test]
fn the_read_view_passes_the_edge_count_through() {
    let failed = CounterfactualStoreErrorV1::StorageFailure;
    let store = FailingReads(failed);
    let scope = pos_core::DependencyReadScopeV1::ParentPrefix {
        timeline: TimelineId::new(),
        through_tick: 1,
    };
    assert_eq!(ReadView(&store).count_dependency_edges(scope), Err(failed));
}
