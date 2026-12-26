use std::{
    num::NonZeroU64,
    pin::pin,
    sync::{
        mpsc::{channel, Receiver, Sender},
        Arc, Mutex, PoisonError, RwLock,
    },
};

use pos_conformance::counterfactual::plan::{PlanExecutionProfileRefV1, PlanTrustPolicyRefV1};
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, ExecutionProfileV1,
    ReplayClaimV1, TrustPolicySnapshotV1,
};
use pos_core::{
    factual_classification_bundle_digest, factual_event_schema_id, ArtifactClaimInputV1,
    ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1, ArtifactTransitionRuleV1,
    CanonicalBytes, Capability, ErasureArtifactClassV1, ErasureContainmentGateV1,
    ErasureReferenceV1, ErasureReplayClaimV1, EventDraft, Hash, Plugin, PluginId,
    RegisteredArtifactV1, ReplayClaimEvaluationV1, ReplayClaimEvaluatorV1, TimelineId,
};
use pos_runtime::counterfactual::coordinator::CounterfactualPendingCommitV1;
use pos_runtime::driver::{DriverRecoveryEvidence, InterventionTargetV1};
use pos_runtime::{
    DeclaredOutputV1, DirectInputRefV1, Driver, ObservationView, PluginRegistry,
    RoomParticipantKindV1, RoomParticipantV1, RuntimeError, StepOutput,
};
use pos_time::counterfactual::dependency_graph::DependencyGraphBoundsV1;

use super::*;
use crate::executor::counterfactual::{
    claim_consents::{ClaimRoomV1, RoomParticipantsV1},
    claim_ports::{
        member::{
            ForkRegistryPortV1, ForkRegistryV1, GatewayMemberPortsV1, MemberInputsPortV1,
            MemberInputsV1, MemberRunSetupV1,
        },
        GatewayClaimRunV1, StoredClaimV1,
    },
    claim_records::{ClaimRefV1, ParentCheckV1},
    claim_run::{
        ClaimDispatcherV1, ClaimOutcomeV1, ClaimRunPortsV1, ClaimStorePortsV1, HostWorkV1,
        ReplayHandlerV1, WriteRefusalV1,
    },
    commit::{
        sources::tests::{must, parent, Sources},
        AdmittedInputsV1, CommitRequestV1,
    },
    member_fork::tests::fork_host,
    member_run::{
        AdmittedV1, BackoffV1, ForkRefusalV1, GuardFailureV1, MemberPortsV1, ResumeStepRefusalV1,
        SuffixOutcomeV1,
    },
    member_steps::{snapshot::DryRunSnapshotV1, MemberHostInputsV1},
    plan_rebuild::{
        tests::{installed, store_file, Fixture},
        ResumeRefusalV1,
    },
    records::{ConsentRefsV1, ForkRequestV1, InterventionRequestV1, MemberStateV1, ParentCutV1},
    run::{DeclaredGenerationV1, FailureAnswerV1, FailureCodeV1, StepFailureV1},
    timelines::{actor_results_root, CounterfactualTimelinesV1},
    worker::{ClaimEndV1, ConsentStopV1},
};

/// The claim's acting entity, which is also the room's participant.
const ENTITY: u128 = 0x52;
const EVENT: &str = "agent.run.alpha";
const FIELD: &str = "velocity";
const WAIT: Duration = Duration::from_secs(30);

fn entity() -> EntityId {
    EntityId::from_ulid(Ulid::from(ENTITY))
}

/// What the test Driver does when its history is restored.
#[derive(Default)]
struct Script {
    hold: Mutex<Option<(Sender<()>, Receiver<()>)>>,
    refuse_history: bool,
}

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

/// Emits one Event a Tick about the acting entity, and names every
/// Intervention it is delivered as an input.
struct TestDriver(Arc<Script>);

impl Driver for TestDriver {
    fn name(&self) -> &'static str {
        "alpha"
    }

    fn intervention_targets(&self) -> Vec<InterventionTargetV1> {
        vec![InterventionTargetV1 {
            target_schema_id: factual_event_schema_id(EVENT),
            target_field: FIELD.to_owned(),
        }]
    }

    fn stage_restore_from_history(
        &mut self,
        _: &DriverRecoveryEvidence,
    ) -> Result<(), RuntimeError> {
        let hold = self
            .0
            .hold
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some((entered, release)) = hold {
            assert!(entered.send(()).is_ok());
            assert!(release.recv_timeout(WAIT).is_ok());
        }
        if self.0.refuse_history {
            Err(RuntimeError::InvalidRecoveryEvidence { reason: "refused" })
        } else {
            Ok(())
        }
    }

    fn step(
        &mut self,
        _: TimelineId,
        observations: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        let draft = EventDraft::new(
            entity(),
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
}

struct TestRegistries(Arc<Script>);

impl ForkRegistryPortV1 for TestRegistries {
    fn fork_registry(&self, _: ClaimRefV1<'_>) -> Option<ForkRegistryV1> {
        let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
        let mut registry = PluginRegistry::new().with_erasure_gate(gate);
        let driver: Box<dyn Driver> = Box::new(TestDriver(Arc::clone(&self.0)));
        must(registry.register_generated(&TestPlugin, None, Some(driver)));
        must(registry.compose_non_participant_drivers());
        Some(ForkRegistryV1 {
            installed: registry.composition(),
            registry,
        })
    }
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

struct TestInputs(AdmittedInputsV1);

impl MemberInputsPortV1 for TestInputs {
    fn member_inputs(&self, _: ClaimRefV1<'_>, _: u8) -> Option<MemberInputsV1> {
        Some(MemberInputsV1 {
            admitted: self.0.clone(),
            host: MemberHostInputsV1 {
                execution_profile: execution_profile(),
                trust_policy: trust_policy(),
                replay_claim: exact_evaluation(),
                bounds: DependencyGraphBoundsV1 {
                    max_nodes: 5_000,
                    max_edges: 5_000,
                },
                evaluator_identity_digest: [0xa2; 32],
            },
        })
    }
}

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
            target_entity_id: Ulid::from(ENTITY),
            field: FIELD.to_owned(),
            value_micro: 7,
            rationale: None,
        }],
    })
}

/// The claim's actor, consenting as the consent tests' Principal does.
fn actor_provision() -> TestResult<LocalPrincipalProvisionV1> {
    let consent = LocalConsentDraftV1 {
        subject: entity(),
        grantee: entity(),
        grants: vec![
            grant_draft("operation", &["timeline"], false),
            grant_draft("operation", &["society.signal"], true),
            grant_draft("action", &["world.action.v1"], false),
        ],
    };
    Ok(LocalPrincipalProvisionV1::try_new_with_consent(
        &principal()?,
        [entity()],
        CONSENTED_OPERATIONS,
        Some(&consent),
    )?)
}

/// One committed claim on a consented Gateway whose host admits Forks.
struct Lab {
    gateway: Gateway,
    app: Router,
    claim: Arc<StoredClaimV1>,
    admitted: AdmittedInputsV1,
    consent_ref: Value,
    timelines: Arc<RwLock<CounterfactualTimelinesV1>>,
    _directory: tempfile::TempDir,
}

/// A lab whose room has one participant, the acting entity as a persona.
async fn lab() -> TestResult<Lab> {
    lab_of(vec![participant(ENTITY, RoomParticipantKindV1::Persona)]).await
}

fn participant(id: u128, kind: RoomParticipantKindV1) -> RoomParticipantV1 {
    RoomParticipantV1 {
        entity_id: EntityId::from_ulid(Ulid::from(id)),
        kind,
    }
}

async fn lab_of(participants: Vec<RoomParticipantV1>) -> TestResult<Lab> {
    let (directory, path) = store_file();
    let store = StoreConfig::Sqlite { path: path.clone() };
    let sources = Sources::of(fork_host(store.clone()), participants);
    let mut admitted = installed(&sources);
    real_bindings(&mut admitted);
    let Fixture {
        sources,
        committed,
        entity: claim_entity,
    } = Fixture::on(sources, request(), ReplayClaimV1::Exact, &[real_bindings]);
    drop(sources);
    provision_consented(&path, &actor_provision()?)?;
    let mode =
        crate::mode_profile::test_binding(crate::mode_profile::GatewayModeProfileIdV1::Local, []);
    let mut host = crate::mode_profile::test_attach_host(fork_host(store), &mode);
    let authorization =
        load_host_local_principal(&mut host, &mode)?.ok_or("a provisioned store recomposes")?;
    let gateway =
        crate::gateway_with_erasure_host_and_authorization(host, [entity()], authorization)?;
    let app = app_of(gateway.clone());
    let session = session_of(&app, entity()).await?;
    let consent_ref = |index: usize| session["consents"][index]["consent_ref"].clone();
    let consent = |index: usize| -> TestResult<Ulid> {
        let text = consent_ref(index);
        Ok(Ulid::from_string(text.as_str().ok_or("no consent")?)?)
    };
    let mut record = committed.claim;
    record.consent_refs = ConsentRefsV1 {
        room: consent(0)?,
        grant: consent(1)?,
    };
    Ok(Lab {
        claim: Arc::new(StoredClaimV1 {
            claim_event_id: committed.claim_event_id,
            entity: claim_entity,
            record,
        }),
        consent_ref: consent_ref(1),
        gateway,
        app,
        admitted,
        timelines: Arc::default(),
        _directory: directory,
    })
}

impl Lab {
    fn ports(&self, script: Script) -> GatewayClaimRunV1<'_> {
        let setup = MemberRunSetupV1 {
            registries: Box::new(TestRegistries(Arc::new(script))),
            inputs: Box::new(TestInputs(self.admitted.clone())),
            timelines: Arc::clone(&self.timelines),
            tick_budget: NonZeroU64::MIN,
        };
        GatewayClaimRunV1::new(
            &self.gateway,
            Arc::clone(&self.claim),
            ParentCheckV1::Skip,
            Arc::new(setup),
        )
    }

    fn member(&self, script: Script) -> GatewayMemberPortsV1<'_> {
        self.ports(script).member_ports(0)
    }

    fn child(&self) -> Option<TimelineId> {
        self.timelines
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .member(self.claim.claim_event_id, 0)
    }

    async fn revoke(&self) -> TestResult {
        let revoked = revoke_with(&self.app, entity(), &self.consent_ref, "revoke-claim").await?;
        assert_eq!(revoked.0, StatusCode::CREATED);
        Ok(())
    }

    async fn freeze(&self, timeline: TimelineId) -> TestResult {
        let frozen = self
            .gateway
            .store
            .run_on_host(move |host| host.freeze_timeline_for_test(timeline))
            .await;
        assert!(matches!(frozen, Ok(Some(()))));
        Ok(())
    }

    async fn close(self) -> TestResult {
        must(self.gateway.shutdown().await);
        drop(self);
        Ok(())
    }
}

struct NoPause;

impl BackoffV1 for NoPause {
    async fn pause(&mut self, _: u32) {}
}

struct NoReplay;

impl ReplayHandlerV1 for NoReplay {
    async fn handle(&mut self, _: Ulid, _: &[u8]) -> ClaimOutcomeV1 {
        ClaimOutcomeV1::Unhandled
    }
}

/// Run the whole claim over `ports` and check its one member completed.
async fn assert_marked_complete(mut ports: GatewayClaimRunV1<'_>, claim: Ulid) {
    let work = HostWorkV1::Counterfactual {
        claim_event_id: claim,
        members: 1,
    };
    let outcome = ClaimDispatcherV1::<NoReplay>::new(None)
        .run(work, &mut ports, &mut NoPause)
        .await;
    assert_eq!(outcome, ClaimOutcomeV1::Marked);
    let written = must(ports.written_results().await);
    let states: Vec<_> = written
        .iter()
        .map(|result| (result.state, result.fork_generation))
        .collect();
    assert_eq!(states, vec![(MemberStateV1::Complete, Some(1))]);
}

/// The dry run's inputs and facts, and the admission of them.
struct DryRun {
    snapshot: Arc<DryRunSnapshotV1>,
    declared: Arc<DeclaredGenerationV1>,
    admitted: AdmittedV1,
    epoch: u64,
}

async fn admit(member: &mut GatewayMemberPortsV1<'_>) -> DryRun {
    must(member.fork_step().await);
    let read = must(member.guarded_read(false).await);
    let epoch = read.revocation_epoch;
    let declared = must(member.declare(&read.snapshot).await);
    must(member.publish(&declared, epoch).await);
    let admitted = must(member.admit(&declared, epoch).await);
    DryRun {
        snapshot: read.snapshot,
        declared,
        admitted,
        epoch,
    }
}

/// Resume the committed member on fresh ports and seal its result.
async fn resume(lab: &Lab) -> [u8; 32] {
    let mut ports = lab.ports(Script::default());
    must(ports.held_member(0).await);
    let mut member = ports.member_ports(0);
    drop(ports);
    must(member.rebuild_step().await);
    assert!(!member.input_erased().await);
    must(member.load_receipt(1).await);
    let mut outcome = must(member.suffix_step().await);
    if let SuffixOutcomeV1::Paused { .. } = outcome {
        outcome = must(member.suffix_step().await);
    }
    must(member.verify_recorded_graph().await);
    drop(member);
    let digest = match outcome {
        SuffixOutcomeV1::Completed(result) => Some(result.result_digest),
        _ => None,
    };
    must(digest.ok_or("the suffix did not complete"))
}

#[tokio::test]
async fn a_claim_runs_its_member_to_completion() -> TestResult {
    let lab = lab().await?;
    assert_eq!(lab.child(), None);
    assert_marked_complete(lab.ports(Script::default()), lab.claim.claim_event_id).await;
    assert!(lab.child().is_some());
    lab.close().await
}

#[tokio::test]
async fn a_member_restarted_mid_suffix_seals_one_result() -> TestResult {
    let lab = lab().await?;
    {
        let mut first = lab.member(Script::default());
        let admitted = admit(&mut first).await;
        assert_eq!(admitted.admitted.fork_generation, 1);
        let paused = SuffixOutcomeV1::Paused {
            committed_through_tick: 2,
        };
        assert_eq!(first.suffix_step().await, Ok(paused));
        drop(first);
    }
    let sealed = resume(&lab).await;
    assert_eq!(resume(&lab).await, sealed);
    {
        let mut ports = lab.ports(Script::default());
        must(ports.held_member(0).await);
        let mut member = ports.member_ports(0);
        drop(ports);
        must(member.rebuild_step().await);
        let lost = ResumeRefusalV1::Claim(ClaimEndV1::Corrupt);
        assert_eq!(
            member.load_receipt(5).await,
            Err(ResumeStepRefusalV1::Read(lost))
        );
        let child = must(lab.child().ok_or("no Fork"));
        lab.freeze(child).await?;
        assert!(member.input_erased().await);
        drop(member);
        let held = lab.ports(Script::default()).held_member(0).await;
        assert_eq!(held, Err(WriteRefusalV1::Erased));
    }
    lab.close().await
}

#[tokio::test]
async fn a_committed_member_is_resumed_by_the_claim_run() -> TestResult {
    let lab = lab().await?;
    {
        let mut first = lab.member(Script::default());
        admit(&mut first).await;
        drop(first);
    }
    assert_marked_complete(lab.ports(Script::default()), lab.claim.claim_event_id).await;
    lab.close().await
}

#[tokio::test]
async fn a_revocation_between_two_steps_stops_the_member_and_closes_its_gate() -> TestResult {
    let lab = lab().await?;
    {
        let mut member = lab.member(Script::default());
        must(member.fork_step().await);
        let read = must(member.guarded_read(false).await);
        let declared = must(member.declare(&read.snapshot).await);
        lab.revoke().await?;
        let revoked = GuardFailureV1::Consent(ConsentStopV1::Revoked);
        let published = member.publish(&declared, read.revocation_epoch).await;
        assert_eq!(published, Err(revoked));
        // The gate now refuses every draft of the dry run.
        assert!(member.declare(&read.snapshot).await.is_err());
        assert_eq!(member.suffix_step().await, Err(revoked));
        drop(member);
    }
    lab.close().await
}

#[tokio::test]
async fn a_step_without_what_an_earlier_one_keeps_is_an_internal_failure() -> TestResult {
    let lab = lab().await?;
    {
        let internal = FailureAnswerV1::Code {
            code: FailureCodeV1::InternalSafeFailure,
            retryable: false,
        };
        let failed = GuardFailureV1::Step(StepFailureV1::Terminal(internal));
        let mut unopened = lab.member(Script::default());
        assert_eq!(unopened.guarded_read(false).await.map(drop), Err(failed));
        assert_eq!(unopened.suffix_step().await, Err(failed));
        assert_eq!(
            unopened.rebuild_step().await,
            Err(ResumeStepRefusalV1::Read(ResumeRefusalV1::Member(internal)))
        );

        let mut opened = lab.member(Script::default());
        must(opened.fork_step().await);
        assert_eq!(opened.suffix_step().await, Err(failed));
        let fork = must(lab.child().ok_or("no Fork"));
        let pending = CounterfactualPendingCommitV1 {
            generation: pos_core::ForkGenerationV1 {
                fork,
                generation: 1,
            },
            invalidation_digest: Hash::from_bytes([1; 32]),
        };
        let unresolved = opened.resolve_pending(pending).await;
        assert!(matches!(
            unresolved,
            Err(GuardFailureV1::Step(StepFailureV1::Restart { .. }))
        ));
        let read = must(opened.guarded_read(false).await);
        drop(opened);
        assert_eq!(
            unopened.declare(&read.snapshot).await.map(drop),
            Err(StepFailureV1::Terminal(internal))
        );
        drop(unopened);
    }
    lab.close().await
}

#[tokio::test]
async fn an_admitted_member_keeps_its_facts_across_a_restarted_read() -> TestResult {
    let lab = lab().await?;
    {
        let mut member = lab.member(Script::default());
        let first = admit(&mut member).await;
        let again = must(member.guarded_read(true).await);
        assert!(matches!(again.generation, Some(Ok(at)) if at.generation == 1));
        assert_eq!(again.revocation_epoch, first.epoch);
        let moved = member.admit(&first.declared, first.epoch + 1).await;
        drop(member);
        assert!(matches!(
            moved,
            Err(GuardFailureV1::Step(StepFailureV1::Restart { .. }))
        ));
        drop(first.snapshot);
    }
    lab.close().await
}

#[tokio::test]
async fn an_erased_content_record_ends_a_step_as_a_deleted_input() -> TestResult {
    let lab = lab().await?;
    {
        let mut member = lab.member(Script::default());
        must(member.fork_step().await);
        assert!(!member.host_poisoned().await);
        let root = actor_results_root(lab.claim.record.actor_entity_id);
        lab.freeze(root).await?;
        let deleted = StepFailureV1::Terminal(FailureAnswerV1::Code {
            code: FailureCodeV1::InputDeleted,
            retryable: false,
        });
        assert_eq!(
            member.guarded_read(false).await.map(drop),
            Err(GuardFailureV1::Step(deleted))
        );
        assert!(!member.input_erased().await);
        drop(member);
    }
    lab.close().await
}

#[tokio::test]
async fn a_history_a_driver_refuses_ends_the_fork_step() -> TestResult {
    let lab = lab().await?;
    {
        let mut member = lab.member(Script {
            refuse_history: true,
            ..Script::default()
        });
        let incomplete = StepFailureV1::Terminal(FailureAnswerV1::Code {
            code: FailureCodeV1::CounterfactualIncomplete,
            retryable: false,
        });
        assert_eq!(
            member.fork_step().await,
            Err(ForkRefusalV1::Guard(GuardFailureV1::Step(incomplete)))
        );
        drop(member);
    }
    lab.close().await
}

/// The fence moves into the store command, so neither a revocation nor a
/// dropped step frees it while the command runs.
#[tokio::test]
async fn a_dropped_step_keeps_the_fence_until_its_command_ends() -> TestResult {
    let lab = lab().await?;
    let (entered, running) = channel();
    let (release, held) = channel();
    {
        let authorization = lab
            .gateway
            .authorization
            .as_deref()
            .ok_or("an authorizer")?;
        let mut member = lab.member(Script {
            hold: Mutex::new(Some((entered, held))),
            refuse_history: false,
        });
        {
            let mut step = pin!(member.fork_step());
            let wait = Duration::from_secs(2);
            assert!(tokio::time::timeout(wait, &mut step).await.is_err());
        }
        tokio::task::spawn_blocking(move || running.recv_timeout(WAIT)).await??;
        let mut revocation = pin!(authorization.exclusive_fence());
        let wait = Duration::from_millis(500);
        assert!(tokio::time::timeout(wait, &mut revocation).await.is_err());
        release.send(())?;
        drop(release);
        drop(tokio::time::timeout(WAIT, revocation).await?);
        drop(member);
    }
    lab.close().await
}

#[tokio::test]
async fn a_participant_who_is_the_acting_person_stops_the_claim() -> TestResult {
    let participants = vec![
        participant(ENTITY, RoomParticipantKindV1::Agent),
        participant(ENTITY + 1, RoomParticipantKindV1::Persona),
    ];
    let lab = lab_of(participants.clone()).await?;
    // The check is given every participant with its kind.
    let room = ClaimRoomV1::default();
    let read = room.participants(&lab.gateway, &lab.claim.record).await;
    assert_eq!(read, Ok(&RoomParticipantsV1::Listed(participants)));
    drop(room);
    let known = ConsentStopV1::ParticipantIsPerson;
    let loaded = lab.ports(Script::default()).consent_stop().await;
    assert_eq!(loaded, Ok(Some(known)));
    {
        let mut member = lab.member(Script::default());
        let refused = ForkRefusalV1::Guard(GuardFailureV1::Consent(known));
        assert_eq!(member.fork_step().await, Err(refused));
        drop(member);
    }
    lab.revoke().await?;
    let revoked = lab.ports(Script::default()).consent_stop().await;
    assert_eq!(revoked, Ok(Some(ConsentStopV1::Revoked)));
    lab.close().await
}
