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
    FactualPrefixReadPortV1, PipelineContractErrorV1, Plugin, PluginId, RegisteredArtifactV1,
    ReplayClaimEvaluationV1, ReplayClaimEvaluatorV1,
};
use pos_runtime::counterfactual::coordinator::{
    CounterfactualFrozenArtifactsV1, CounterfactualHostPreflightV1, FrozenArtifactAvailabilityV1,
    InterventionDecisionV1,
};
use pos_runtime::counterfactual::suffix::CounterfactualSuffixRunV1;
use pos_runtime::driver::InterventionTargetV1;
use pos_runtime::{
    DeclaredOutputV1, DirectInputRefV1, Driver, ErasureCoordinatorCompositionV1,
    ErasureExecutionHostV1, LocalScheduledAdmissionHostV1, ObservationView, RuntimeError,
    StepOutput, TimelineHistorySegment,
};
use pos_store::memory::MemoryStore;
use pos_store::ClassifiedProvenanceErrorV1;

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
        let draft = EventDraft::new(
            EntityId::from_ulid(Ulid::from(ENTITY)),
            Kind::new(self.event_type),
            CanonicalBytes::from_static(b"run"),
        );
        let output = DeclaredOutputV1 {
            draft,
            direct_inputs: self.inputs(&observations),
        };
        Ok(StepOutput::declared(Vec::new(), vec![output]))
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
    let host =
        LocalScheduledAdmissionHostV1::shared(&AuthorityTrustRootSealV1::for_composition_root())?;
    let revisions = host.observe(registry, store, timeline)?;
    let events = store.read(timeline, SeqRange::all())?;
    let ancestry = fork_ancestry(&*store, timeline)?;
    let through = store.logical_head(timeline)?;
    let drafts = registry.step_all_anchored_with_events(timeline, &ancestry, through, &events)?;
    if drafts.is_empty() {
        registry.commit_step_at(through, 0)?;
    } else {
        let head = store.logical_head(timeline)?;
        host.admit(registry, store, revisions, head, 0)?;
    }
    Ok(store.last_committed_factual_tick(timeline)?)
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
    let root = store.create_timeline("factual")?.id();
    let input = EventDraft::new(
        EntityId::from_ulid(Ulid::from(20_u128)),
        Kind::new(INPUT_EVENT),
        CanonicalBytes::from_static(b"input"),
    );
    store.append(root, &[input])?;
    run_pass(store, &mut registry, root)?;
    let cut = run_pass(store, &mut registry, root)?;
    Ok((root, cut))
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
        value_digest: [2; 32],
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

fn plan_for(
    root: TimelineId,
    cut: FactualHeadV1,
    offset: u64,
    policy: UnknownEdgePolicyV1,
) -> TestResult<Inputs> {
    let profile = ExecutionProfileV1::from_canonical_cbor(&draft_execution_profile_bytes_v1(
        "deterministic-local-v1",
    )?)?;
    let snapshot =
        TrustPolicySnapshotV1::from_canonical_cbor(&draft_trust_policy_snapshot_bytes_v1()?)?;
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
        execution_profile: PlanExecutionProfileRefV1::from_execution_profile_v1(&profile)?,
        trust_policy: PlanTrustPolicyRefV1::from_trust_policy_snapshot_v1(&snapshot)?,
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
    Ok(Inputs {
        plan,
        profile,
        snapshot,
        claim: exact_evaluation()?,
    })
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

struct Lab {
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

fn build(
    offset: u64,
    policy: UnknownEdgePolicyV1,
    with_delta: bool,
) -> TestResult<(Inputs, Lab, Arc<AtomicBool>)> {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    let names = Arc::new(AtomicBool::new(true));
    let mut store = MemoryStore::new();
    store.bind_erasure_gate(Arc::clone(&gate))?;
    let (root, cut) = factual_history(&mut store, &gate, &names)?;
    let (mut runtime, fork) = fork_runtime(&mut store, &gate, &names, (root, cut))?;
    if with_delta {
        register(&mut runtime, &DELTA, &names)?;
    }
    let consent = Arc::new(ForkConsentGateV1::new([EntityId::from_ulid(Ulid::from(
        ENTITY,
    ))]));
    let registry = runtime.with_consent_gate(Arc::<ForkConsentGateV1>::clone(&consent));
    let lab = Lab {
        host: host(store)?,
        registry,
        fork,
        gate: consent,
    };
    Ok((plan_for(root, cut, offset, policy)?, lab, names))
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
    lab.lend(|ports, registry| run.declare(ports, registry))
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
    lab.lend(|ports, registry| run.admit(ports, registry, declared))
}

fn suffix(
    lab: &mut Lab,
    run: &MemberExecutionV1<'_, Decides>,
    receipt: CounterfactualGenerationReceiptV1,
) -> TestResult<Result<CounterfactualSuffixStepV1, StepFailureV1>> {
    lab.lend(|ports, registry| run.suffix_step(ports, registry, receipt, NonZeroU64::MIN))
}

struct Admitted {
    declared: DeclaredGenerationV1,
    receipt: CounterfactualGenerationReceiptV1,
}

fn admit_all(lab: &mut Lab, run: &MemberExecutionV1<'_, Decides>) -> TestResult<Admitted> {
    let declared = settled(declare(lab, run)?)?;
    settled(publish(lab, run, &declared)?)?;
    let receipt = settled(admit(lab, run, &declared)?)?;
    Ok(Admitted { declared, receipt })
}

fn paused_through(step: &CounterfactualSuffixStepV1) -> TestResult<u64> {
    match step {
        CounterfactualSuffixStepV1::Paused(resume) => Ok(resume.committed_through_tick),
        CounterfactualSuffixStepV1::Sealed(_) => Err("the suffix sealed".into()),
    }
}

fn sealed(step: CounterfactualSuffixStepV1) -> TestResult<CounterfactualSuffixRunV1> {
    match step {
        CounterfactualSuffixStepV1::Sealed(run) => Ok(run),
        CounterfactualSuffixStepV1::Paused(_) => Err("the suffix paused".into()),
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
    let through = paused_through(&settled(suffix(&mut lab, &run, receipt)?)?)?;
    assert_eq!(through, plan.first_tick + 1);
    let finished = sealed(settled(suffix(&mut lab, &run, receipt)?)?)?;
    assert_eq!(finished.failure, None);
    assert_eq!(finished.checkpoints.len(), 3);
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
fn a_pending_commit_without_a_receipt_is_a_storage_failure() -> TestResult {
    let (_, mut lab) = standard()?;
    let pending = CounterfactualPendingCommitV1 {
        generation: first_generation(lab.fork),
        invalidation_digest: Hash::from_bytes([9; 32]),
    };
    let resolved = lab.lend(|ports, _| resolve_pending(ports, pending))?;
    assert_eq!(
        resolved.err(),
        Some(StepFailureV1::Retry {
            then: TEMPORARILY_UNAVAILABLE
        })
    );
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
fn a_missing_fork_is_not_found_in_every_step() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let real = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &real)?;
    let run = inputs.execution(TimelineId::new(), &ALLOW);
    let erased = Some(StepFailureV1::Terminal(
        FailureAnswerV1::InputDeletedIfErased,
    ));
    assert_eq!(declare(&mut lab, &run)?.err(), erased);
    assert_eq!(publish(&mut lab, &run, &admitted.declared)?.err(), erased);
    assert_eq!(admit(&mut lab, &run, &admitted.declared)?.err(), erased);
    assert_eq!(suffix(&mut lab, &run, admitted.receipt)?.err(), erased);
    Ok(())
}

#[test]
fn a_missing_parent_prefix_is_not_found() -> TestResult {
    let (mut inputs, mut lab) = standard()?;
    inputs.plan.parent_timeline_id = TimelineId::new().inner().to_bytes();
    let run = inputs.execution(lab.fork, &ALLOW);
    assert_eq!(
        declare(&mut lab, &run)?.err(),
        Some(StepFailureV1::Terminal(
            FailureAnswerV1::InputDeletedIfErased
        ))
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

#[test]
fn a_gate_that_refuses_a_suffix_tick_ends_the_member_incomplete() -> TestResult {
    let (inputs, mut lab) = standard()?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let admitted = admit_all(&mut lab, &run)?;
    lab.gate.set_standing(false);
    assert_eq!(
        suffix(&mut lab, &run, admitted.receipt)?.err(),
        Some(StepFailureV1::Terminal(INCOMPLETE))
    );
    Ok(())
}

#[test]
fn a_fallback_declaration_starts_at_the_plan_first_tick() -> TestResult {
    let (inputs, mut lab, _) = build(1, UnknownEdgePolicyV1::FullSuffixFromCut, true)?;
    let run = inputs.execution(lab.fork, &ALLOW);
    let declared = settled(declare(&mut lab, &run)?)?;
    let frontier = declared.derivation.frontier;
    assert_eq!(frontier.global_frontier_tick, inputs.plan.first_tick);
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

#[test]
fn a_plan_without_interventions_declares_from_its_first_tick() {
    let plan = plan_with(UnknownEdgePolicyV1::Reject, 4, &[]);
    assert_eq!(candidate_ticks(&plan), vec![4]);
}

fn entity(value: u128) -> EntityId {
    EntityId::from_ulid(Ulid::from(value))
}

fn authorize(gate: &ForkConsentGateV1, subject: EntityId) -> Result<(), ConsentError> {
    gate.authorize_event(TimelineId::new(), subject, &Kind::new("agent.event"), 0, 0)
}

#[test]
fn the_gate_permits_a_listed_entity_while_the_consents_stand() {
    let gate = ForkConsentGateV1::new([entity(1)]);
    assert_eq!(authorize(&gate, entity(1)), Ok(()));
}

#[test]
fn the_gate_refuses_an_entity_it_does_not_list() {
    let gate = ForkConsentGateV1::new([entity(1)]);
    assert_eq!(authorize(&gate, entity(2)), Err(ConsentError::NoConsent));
}

#[test]
fn the_gate_refuses_every_draft_once_a_consent_is_gone() {
    let gate = ForkConsentGateV1::new([entity(1)]);
    gate.set_standing(false);
    assert_eq!(authorize(&gate, entity(1)), Err(ConsentError::Revoked));
    gate.set_standing(true);
    assert_eq!(authorize(&gate, entity(1)), Ok(()));
}

#[test]
fn the_gate_never_issues_a_capability_token() {
    let gate = ForkConsentGateV1::new([entity(1)]);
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
            CoreError::Storage("down".to_owned()),
            retry(TEMPORARILY_UNAVAILABLE),
        ),
        (
            CoreError::IdGenerationOverflow,
            StepFailureV1::Terminal(INTERNAL),
        ),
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
fn admission_conflicts_retry_with_an_answer_by_cause() {
    use InvalidationConflictV1 as Conflict;
    let append = code_answer(FailureCodeV1::AppendConflict, true);
    assert_all(vec![
        (
            conflict(Conflict::ErasureEpoch),
            retry(code_answer(FailureCodeV1::InputDeleted, false)),
        ),
        (
            conflict(Conflict::TrustEpoch),
            retry(code_answer(FailureCodeV1::IncompatibleProfile, false)),
        ),
        (conflict(Conflict::LogicalHead), retry(append)),
        (conflict(Conflict::PlanDigest), retry(append)),
        (conflict(Conflict::PriorGeneration), retry(append)),
        (conflict(Conflict::RevocationEpoch), retry(append)),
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
    ];
    for (failure, expected) in cases {
        assert_eq!(StepFailureV1::from(&failure), expected);
    }
}
