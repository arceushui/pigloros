use std::sync::{atomic::AtomicBool, Arc, RwLock};

use pos_conformance::counterfactual::plan::{PlanExecutionProfileRefV1, PlanTrustPolicyRefV1};
use pos_conformance::counterfactual::result::CounterfactualTerminalStateV1;
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, ReplayClaimV1,
};
use pos_core::{
    factual_classification_bundle_digest, factual_event_schema_id, ArtifactClaimInputV1,
    ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1, ArtifactTransitionRuleV1,
    CanonicalBytes, Capability, CounterfactualFactsV1, CounterfactualStoreErrorV1, EntityId,
    ErasureArtifactClassV1, ErasureContainmentGateV1, ErasureHostErrorV1, ErasureReferenceV1,
    ErasureReplayClaimV1, EventDraft, ForkGenerationV1, Hash, Kind, Plugin, PluginId,
    RegisteredArtifactV1, ReplayClaimEvaluatorV1,
};
use pos_runtime::counterfactual::suffix::{CounterfactualSuffixKeptV1, CounterfactualSuffixRunV1};
use pos_runtime::driver::InterventionTargetV1;
use pos_runtime::{
    DeclaredOutputV1, DirectInputRefV1, Driver, ObservationView, RuntimeError, StepOutput,
};
use pos_store::StoreConfig;
use ulid::Ulid;

use super::*;
use crate::executor::counterfactual::{
    commit::{
        sources::tests::{must, parent, Sources},
        AdmittedInputsV1, CommitRequestV1,
    },
    member_fork::{
        fork_member,
        tests::{composition, fork_host, poison},
        PreForkInputsV1,
    },
    plan_rebuild::tests::{admission_of, installed, Change, Fixture},
    records::{ForkRequestV1, InterventionRequestV1, ParentCutV1},
    run::ForkConsentGateV1,
    timelines::actor_results_root,
};

const EVENT: &str = "agent.run.alpha";
const FIELD: &str = "velocity";
const PARTICIPANT: u128 = 0x52;
pub(super) const EPOCH: u64 = 7;
pub(super) const BOUNDS: DependencyGraphBoundsV1 = DependencyGraphBoundsV1 {
    max_nodes: 5_000,
    max_edges: 5_000,
};

struct TestPlugin;

impl Plugin for TestPlugin {
    fn id(&self) -> PluginId {
        PluginId::from_ulid(Ulid::from(0x6101_u128))
    }

    fn name(&self) -> &'static str {
        "alpha"
    }

    fn capability(&self) -> Capability {
        Capability {
            owned_event_types: vec![Kind::new(EVENT)],
            owned_entity_kinds: Vec::new(),
            has_driver: true,
            has_reducer: false,
        }
    }
}

/// Emits one Event a Tick, and names every Intervention it is delivered as an
/// input of its step and of that Event.
struct TestDriver {
    subscriptions: Vec<Kind>,
}

impl Driver for TestDriver {
    fn name(&self) -> &'static str {
        "alpha"
    }

    fn event_subscriptions(&self) -> &[Kind] {
        &self.subscriptions
    }

    fn intervention_targets(&self) -> Vec<InterventionTargetV1> {
        vec![InterventionTargetV1 {
            target_schema_id: factual_event_schema_id(EVENT),
            target_field: FIELD.to_owned(),
        }]
    }

    fn step(
        &mut self,
        _: TimelineId,
        observations: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        let draft = EventDraft::new(
            participant(),
            Kind::new(EVENT),
            CanonicalBytes::from_static(b"run"),
        );
        let delivered: Vec<DirectInputRefV1> = observations
            .interventions()
            .iter()
            .map(|input| DirectInputRefV1::NodeDigest {
                digest: input.root(),
            })
            .collect();
        let output = DeclaredOutputV1 {
            draft,
            direct_inputs: delivered.clone(),
        };
        Ok(StepOutput::declared(delivered, vec![output]))
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

fn participant() -> EntityId {
    EntityId::from_ulid(Ulid::from(PARTICIPANT))
}

pub(super) fn registry(
    gate: &Arc<ErasureContainmentGateV1>,
    subscriptions: &[&str],
) -> PluginRegistry {
    let mut registry =
        PluginRegistry::new().with_erasure_gate(Arc::<ErasureContainmentGateV1>::clone(gate));
    let driver: Box<dyn Driver> = Box::new(TestDriver {
        subscriptions: subscriptions.iter().copied().map(Kind::new).collect(),
    });
    must(registry.register_generated(&TestPlugin, None, Some(driver)));
    must(registry.compose_non_participant_drivers());
    registry
}

pub(super) fn consent() -> Arc<ForkConsentGateV1> {
    Arc::new(ForkConsentGateV1::new(participant(), []))
}

fn execution_profile() -> ExecutionProfileV1 {
    let bytes = must(draft_execution_profile_bytes_v1("deterministic-local-v1"));
    must(ExecutionProfileV1::from_canonical_cbor(&bytes))
}

fn trust_policy() -> TrustPolicySnapshotV1 {
    let bytes = must(draft_trust_policy_snapshot_bytes_v1());
    must(TrustPolicySnapshotV1::from_canonical_cbor(&bytes))
}

fn exact_evaluation() -> ReplayClaimEvaluationV1 {
    let claim = ErasureReplayClaimV1::Exact;
    must(ReplayClaimEvaluatorV1::evaluate(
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
    ))
}

/// The bindings an admission checks against the host's real records.
fn real_bindings(admitted: &mut AdmittedInputsV1) {
    let bindings = &mut admitted.bindings;
    bindings.parent_cut_tick = 0;
    bindings.execution_profile = must(PlanExecutionProfileRefV1::from_execution_profile_v1(
        &execution_profile(),
    ));
    bindings.trust_policy = must(PlanTrustPolicyRefV1::from_trust_policy_snapshot_v1(
        &trust_policy(),
    ));
    bindings.classification_bundle_digest = *factual_classification_bundle_digest().as_bytes();
    admitted.schema_ids = vec![vec![factual_event_schema_id(EVENT)]];
}

const CHANGES: &[Change] = &[real_bindings];

/// A Fork of three Ticks with one Intervention at the first.
fn request() -> CommitRequestV1 {
    CommitRequestV1::Fork(ForkRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: ParentCutV1 {
            timeline_id: parent().inner(),
            seq: 2,
        },
        horizon_ticks: 3,
        profile_id: "deterministic-local-v1".to_owned(),
        label: "first".to_owned(),
        interventions: vec![InterventionRequestV1 {
            effective_tick: 1,
            ordinal: 0,
            target_entity_id: Ulid::from(PARTICIPANT),
            field: FIELD.to_owned(),
            value_micro: 7,
            rationale: None,
        }],
    })
}

/// One committed claim whose member 0 has its Fork Timeline. The steps run as
/// `member`, 0 unless a test changes it.
pub(super) struct Lab {
    member: u8,
    pub(super) fixture: Fixture,
    pub(super) forked: ForkedMemberV1,
    pub(super) inputs: MemberHostInputsV1,
    pub(super) replay_claim: ReplayClaimEvaluationV1,
    registry: PluginRegistry,
    gate: Arc<ForkConsentGateV1>,
}

impl Lab {
    pub(super) fn new(config: StoreConfig) -> Self {
        let sources = Sources::on(fork_host(config));
        let mut fixture = Fixture::on(sources, request(), ReplayClaimV1::Exact, CHANGES);
        let mut admitted = installed(&fixture.sources);
        real_bindings(&mut admitted);
        let admission = admission_of(admitted, FIELD);
        let claim = ClaimRefV1 {
            claim_event_id: fixture.committed.claim_event_id,
            entity: fixture.entity,
            record: &fixture.committed.claim,
        };
        let pre_fork = PreForkInputsV1 {
            admission,
            installed: composition(None),
            built: composition(None),
            models_admitted: true,
        };
        let timelines = RwLock::default();
        let host = &mut fixture.sources.host;
        let forked = must(fork_member(host, &timelines, claim, 0, pre_fork));
        let gate = consent();
        let registry = registry(&Arc::new(ErasureContainmentGateV1::new_test_open()), &[])
            .with_consent_gate(Arc::<ForkConsentGateV1>::clone(&gate));
        let inputs = MemberHostInputsV1 {
            execution_profile: execution_profile(),
            trust_policy: trust_policy(),
            bounds: BOUNDS,
            evaluator_identity_digest: [0xa2; 32],
        };
        Self {
            member: 0,
            fixture,
            forked,
            inputs,
            replay_claim: exact_evaluation(),
            registry,
            gate,
        }
    }

    fn run<T>(
        &mut self,
        step: impl FnOnce(&MemberStepsV1<'_>, &mut ErasureExecutionHostV1, &mut PluginRegistry) -> T,
    ) -> T {
        let steps = MemberStepsV1 {
            claim: ClaimRefV1 {
                claim_event_id: self.fixture.committed.claim_event_id,
                entity: self.fixture.entity,
                record: &self.fixture.committed.claim,
            },
            member: self.member,
            forked: &self.forked,
            inputs: &self.inputs,
            replay_claim: &self.replay_claim,
        };
        step(&steps, &mut self.fixture.sources.host, &mut self.registry)
    }

    const fn fork(&self) -> TimelineId {
        self.forked.timeline_id
    }

    /// The Fork generation a restarted attempt's guarded read saw.
    fn read(
        &mut self,
        restarted: bool,
    ) -> Result<Option<Result<ForkGenerationV1, CounterfactualStoreErrorV1>>, GuardFailureV1> {
        self.run(|steps, host, _| steps.guarded_read(host, restarted, EPOCH))
            .map(|read| {
                assert_eq!(read.revocation_epoch, EPOCH);
                assert_eq!(read.snapshot.revocation_epoch(), EPOCH);
                read.generation
            })
    }

    fn declared(&mut self) -> DeclaredGenerationV1 {
        let read = must(self.run(|steps, host, _| steps.guarded_read(host, false, EPOCH)));
        let abandoned = AtomicBool::new(false);
        must(self.run(|steps, _, registry| steps.declare(&read.snapshot, registry, &abandoned)))
    }

    fn publish(
        &mut self,
        declared: &DeclaredGenerationV1,
        current: u64,
    ) -> Result<(), GuardFailureV1> {
        self.run(|steps, host, _| steps.publish(host, declared, EPOCH, current))
    }

    fn admit(
        &mut self,
        declared: &DeclaredGenerationV1,
        current: u64,
    ) -> Result<AdmittedMemberV1, GuardFailureV1> {
        self.run(|steps, host, registry| steps.admit(host, registry, declared, EPOCH, current))
    }

    fn published(&mut self) -> DeclaredGenerationV1 {
        let declared = self.declared();
        must(self.publish(&declared, EPOCH));
        declared
    }

    fn admitted(&mut self) -> (DeclaredGenerationV1, AdmittedMemberV1) {
        let declared = self.published();
        let admitted = must(self.admit(&declared, EPOCH));
        (declared, admitted)
    }

    fn resolve(
        &mut self,
        receipt: CounterfactualGenerationReceiptV1,
    ) -> Result<AdmittedMemberV1, GuardFailureV1> {
        let pending = CounterfactualPendingCommitV1 {
            generation: receipt.generation(),
            invalidation_digest: receipt.invalidation_digest(),
        };
        self.run(|steps, host, _| steps.resolve_pending(host, pending))
    }

    fn suffix(
        &mut self,
        receipt: CounterfactualGenerationReceiptV1,
    ) -> Result<SuffixOutcomeV1, GuardFailureV1> {
        self.run(|steps, host, registry| {
            steps.suffix_step(
                host,
                registry,
                receipt,
                NonZeroU64::MIN,
                &mut CounterfactualSuffixKeptV1::default(),
            )
        })
    }

    fn verify(&mut self) -> Result<(), GuardFailureV1> {
        self.run(|steps, host, _| {
            let mut progress = RecordedGraphProgressV1::default();
            steps
                .verify_recorded_graph(host, &mut progress)
                .map(|finished| assert!(finished))
        })
    }
}

fn completed(outcome: SuffixOutcomeV1) -> CounterfactualResultV1 {
    must(match outcome {
        SuffixOutcomeV1::Completed(result) => Ok(result),
        other => Err(format!("the suffix did not complete: {other:?}")),
    })
}

fn assert_full_run(config: StoreConfig) {
    let mut lab = Lab::new(config);
    let fork = lab.fork();
    assert_eq!(lab.read(false), Ok(None));
    let unpublished = Some(Err(CounterfactualStoreErrorV1::ForkNotFound));
    assert_eq!(lab.read(true), Ok(unpublished));

    let declared = lab.declared();
    let plan = lab.forked.rebuilt.plan.clone();
    let frontier = &declared.derivation.frontier;
    assert_eq!(frontier.global_frontier_tick, 1);
    let facts = CounterfactualFactsV1 {
        plan_digest: Hash::from_bytes(plan.plan_digest),
        dependency_graph_digest: Hash::from_bytes(frontier.dependency_graph_digest),
        trust_epoch: plan.trust_policy.epoch,
        revocation_epoch: EPOCH,
        erasure_epoch: 0,
    };
    assert_eq!(declared.facts, facts);
    assert_eq!(lab.publish(&declared, EPOCH), Ok(()));

    let admitted = must(lab.admit(&declared, EPOCH));
    let generation = ForkGenerationV1 {
        fork,
        generation: 1,
    };
    let expected = AdmittedV1 {
        fork_generation: 1,
        provenance: lab.forked.rebuilt.provenance.clone(),
        committed_through_tick: 1,
    };
    assert_eq!(admitted.admitted, expected);
    assert_eq!(admitted.receipt.generation(), generation);
    assert_eq!(admitted.receipt.facts(), facts);
    assert_eq!(lab.resolve(admitted.receipt), Ok(admitted.clone()));
    assert_eq!(lab.read(true), Ok(Some(Ok(generation))));

    let paused = SuffixOutcomeV1::Paused {
        committed_through_tick: 2,
    };
    assert_eq!(lab.suffix(admitted.receipt), Ok(paused));
    let result = completed(must(lab.suffix(admitted.receipt)));
    let identities = worker_identities(lab.fixture.committed.claim_event_id, 0);
    assert_eq!(
        result.terminal_state,
        CounterfactualTerminalStateV1::Completed
    );
    assert_eq!(result.result_id, identities.result_id);
    assert_eq!(result.plan_digest, plan.plan_digest);
    assert_eq!(result.fork_id, fork.inner().to_bytes());
    assert_eq!(result.fork_generation, 1);
    assert_eq!(result.committed_through_tick, Some(3));
    assert_eq!(lab.verify(), Ok(()));
}

#[test]
fn a_member_runs_its_steps_to_the_horizon() {
    assert_full_run(StoreConfig::Memory);
}

#[test]
fn a_member_runs_its_steps_to_the_horizon_over_sqlite() {
    assert_full_run(StoreConfig::SqliteInMemory);
}

#[test]
fn a_members_ordinal_names_its_identities() {
    let mut lab = Lab::new(StoreConfig::Memory);
    lab.member = 1;
    let (_, admitted) = lab.admitted();
    must(lab.suffix(admitted.receipt));
    let result = completed(must(lab.suffix(admitted.receipt)));
    let identities = worker_identities(lab.fixture.committed.claim_event_id, 1);
    assert_eq!(result.result_id, identities.result_id);
}

#[test]
fn a_published_digest_that_differs_from_the_recorded_graph_ends_incomplete() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let (declared, admitted) = lab.admitted();
    must(lab.suffix(admitted.receipt));
    completed(must(lab.suffix(admitted.receipt)));
    let other = DeclaredGenerationV1 {
        facts: CounterfactualFactsV1 {
            dependency_graph_digest: Hash::from_bytes([0xee; 32]),
            ..declared.facts
        },
        ..declared
    };
    assert_eq!(lab.publish(&other, EPOCH), Ok(()));
    let incomplete = StepFailureV1::Terminal(FailureAnswerV1::Code {
        code: FailureCodeV1::CounterfactualIncomplete,
        retryable: false,
    });
    assert_eq!(lab.verify(), Err(GuardFailureV1::Step(incomplete)));
}

const MOVED: GuardFailureV1 = GuardFailureV1::Step(StepFailureV1::Restart {
    then: FailureAnswerV1::Code {
        code: FailureCodeV1::AppendConflict,
        retryable: true,
    },
});

fn assert_moved_epoch(config: StoreConfig) {
    let mut lab = Lab::new(config);
    let fork = lab.fork();
    let declared = lab.declared();
    assert_eq!(lab.publish(&declared, EPOCH + 1), Err(MOVED));
    let unpublished = Some(Err(CounterfactualStoreErrorV1::ForkNotFound));
    assert_eq!(lab.read(true), Ok(unpublished));
    assert_eq!(lab.publish(&declared, EPOCH), Ok(()));
    assert_eq!(lab.admit(&declared, EPOCH + 1), Err(MOVED));
    let initial = ForkGenerationV1 {
        fork,
        generation: 0,
    };
    assert_eq!(lab.read(true), Ok(Some(Ok(initial))));
}

#[test]
fn a_moved_revocation_epoch_writes_nothing() {
    assert_moved_epoch(StoreConfig::Memory);
}

#[test]
fn a_moved_revocation_epoch_writes_nothing_over_sqlite() {
    assert_moved_epoch(StoreConfig::SqliteInMemory);
}

#[test]
fn an_admission_decides_by_the_rooms_scope_and_the_pinned_authority() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let declared = lab.published();
    let scope = std::mem::take(&mut lab.forked.rebuilt.scope);
    assert_eq!(
        lab.admit(&declared, EPOCH),
        Err(GuardFailureV1::Step(INTERNAL))
    );
    lab.forked.rebuilt.scope = scope;
    lab.forked.rebuilt.authority.principal_id = "another".to_owned();
    let unauthorized = StepFailureV1::Terminal(FailureAnswerV1::Code {
        code: FailureCodeV1::Unauthorized,
        retryable: false,
    });
    assert_eq!(
        lab.admit(&declared, EPOCH),
        Err(GuardFailureV1::Step(unauthorized))
    );
}

#[test]
fn a_refused_suffix_tick_keeps_the_sealed_result() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let (_, admitted) = lab.admitted();
    lab.gate.set_standing(false);
    let outcome = must(lab.suffix(admitted.receipt));
    let refused = must(match outcome {
        SuffixOutcomeV1::Failed { failure, result } => Ok((failure, result)),
        other => Err(format!("the suffix did not fail: {other:?}")),
    });
    let incomplete = StepFailureV1::Terminal(FailureAnswerV1::Code {
        code: FailureCodeV1::CounterfactualIncomplete,
        retryable: false,
    });
    assert_eq!(refused.0, incomplete);
    assert_eq!(
        refused.1.terminal_state,
        CounterfactualTerminalStateV1::Failed
    );
    assert_eq!(refused.1.committed_through_tick, Some(1));
}

fn assert_poisoned(config: StoreConfig) {
    let mut lab = Lab::new(config);
    let (declared, admitted) = lab.admitted();
    let fork = lab.fork();
    poison(&mut lab.fixture.sources.host, fork);
    assert_eq!(lab.read(false), Err(GuardFailureV1::Held));
    assert_eq!(lab.admit(&declared, EPOCH), Err(GuardFailureV1::Held));
    assert_eq!(lab.suffix(admitted.receipt), Err(GuardFailureV1::Held));
    assert_eq!(lab.publish(&declared, EPOCH), Err(GuardFailureV1::Held));
    assert_eq!(lab.resolve(admitted.receipt), Err(GuardFailureV1::Held));
    assert_eq!(lab.verify(), Err(GuardFailureV1::Held));
}

#[test]
fn a_poisoned_host_holds_every_step() {
    assert_poisoned(StoreConfig::Memory);
}

#[test]
fn a_poisoned_host_holds_every_step_over_sqlite() {
    assert_poisoned(StoreConfig::SqliteInMemory);
}

#[test]
fn a_frozen_fork_refuses_the_lending() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let declared = lab.declared();
    let fork = lab.fork();
    lab.fixture.sources.host.freeze_timeline_for_test(fork);
    let frozen = GuardFailureV1::Lending(ErasureHostErrorV1::AccessFrozen);
    assert_eq!(lab.read(false), Err(frozen));
    assert_eq!(lab.publish(&declared, EPOCH), Err(frozen));
}

#[test]
fn an_erased_content_record_ends_a_step_as_a_deleted_input() {
    let mut lab = Lab::new(StoreConfig::Memory);
    let (declared, admitted) = lab.admitted();
    let root = actor_results_root(lab.fixture.committed.claim.actor_entity_id, 1);
    lab.fixture.sources.host.freeze_timeline_for_test(root);
    let deleted = GuardFailureV1::Step(INPUT_DELETED);
    assert_eq!(lab.read(false), Err(deleted));
    assert_eq!(lab.admit(&declared, EPOCH), Err(deleted));
    assert_eq!(lab.suffix(admitted.receipt), Err(deleted));
}

#[test]
fn each_failed_value_read_answers_by_its_cause() {
    use InterventionValuesErrorV1 as Read;
    let retried = GuardFailureV1::Step(stale_pin());
    let unavailable = GuardFailureV1::Step(StepFailureV1::Retry {
        then: FailureAnswerV1::Code {
            code: FailureCodeV1::InternalSafeFailure,
            retryable: false,
        },
    });
    let cases = [
        (Read::Missing, GuardFailureV1::Step(INTERNAL)),
        (Read::Corrupt, GuardFailureV1::Step(INTERNAL)),
        (Read::Erased, GuardFailureV1::Step(INPUT_DELETED)),
        (Read::Host(ErasureHostErrorV1::AdapterFailure), retried),
        (
            Read::Host(ErasureHostErrorV1::ModeBindingStale),
            GuardFailureV1::Step(StepFailureV1::StaleStop),
        ),
        (
            Read::Host(ErasureHostErrorV1::RecoveryUnavailable),
            unavailable,
        ),
        (Read::Authority(ConsentAuthorityErrorV1::Busy), retried),
        (
            Read::Authority(ConsentAuthorityErrorV1::LeaseFenced),
            GuardFailureV1::Held,
        ),
        (
            Read::Authority(ConsentAuthorityErrorV1::Quarantined),
            GuardFailureV1::Held,
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(value_failure(error), expected);
    }
}

#[test]
fn a_sealed_result_that_does_not_decode_is_a_step_failure() {
    let run = CounterfactualSuffixRunV1 {
        checkpoints: Vec::new(),
        result: vec![0],
        failure: None,
    };
    let expected = CounterfactualResultV1::from_canonical_cbor(&[0])
        .map(SuffixOutcomeV1::Completed)
        .map_err(StepFailureV1::from);
    assert!(expected.is_err());
    let progress = SuffixProgressV1::Completed(Box::new(run));
    assert_eq!(suffix_outcome(progress), expected);
}
