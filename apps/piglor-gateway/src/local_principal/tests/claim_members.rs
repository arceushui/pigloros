use std::{
    num::NonZeroU64,
    pin::pin,
    sync::{
        mpsc::{channel, Receiver, Sender},
        Arc, Mutex, PoisonError, RwLock,
    },
};

use pos_conformance::counterfactual::plan::{PlanExecutionProfileRefV1, PlanTrustPolicyRefV1};
use pos_conformance::counterfactual::result::CounterfactualResultV1;
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, ExecutionProfileV1,
    ReplayClaimV1, TrustPolicySnapshotV1, UnknownEdgePolicyV1,
};
use pos_core::{
    factual_classification_bundle_digest, factual_event_schema_id, CanonicalBytes, Capability,
    ErasureContainmentGateV1, EventDraft, EventReadBounds, Hash, Plugin, PluginId, SeqRange,
    TimelineId,
};
use pos_plugin_society::{decode_signal, SocietyArea};
use pos_runtime::counterfactual::coordinator::CounterfactualPendingCommitV1;
use pos_runtime::driver::{DriverRecoveryEvidence, InterventionTargetV1};
use pos_runtime::{
    DeclaredOutputV1, DirectInputRefV1, Driver, ModelClosureV1, ObservationView, PluginRegistry,
    RoomParticipantKindV1, RoomParticipantV1, RuntimeError, StepOutput,
};
use pos_time::counterfactual::dependency_graph::DependencyGraphBoundsV1;

use super::*;

mod parity;

use crate::counterfactual_service::{
    start,
    tests::{results_of, until_marked},
};
use crate::executor::counterfactual::{
    claim_consents::{tests::pinned_consented, ClaimRoomV1, RoomParticipantsV1},
    claim_ports::{
        member::{
            ForkRegistryPortV1, ForkRegistryV1, GatewayMemberPortsV1, MemberInputsPortV1,
            MemberInputsV1, MemberRunSetupV1, UninstalledMemberPortsV1,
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
    host::{scan_requests, TERMINAL_EVENT_TYPE},
    member_fork::tests::{fork_host, poison},
    member_run::{
        run_member, AdmittedV1, BackoffV1, ForkRefusalV1, GuardFailureV1, MemberOutcomeV1,
        MemberPortsV1, RecordedGraphCheckV1, ResumeStepRefusalV1, SuffixOutcomeV1,
    },
    member_steps::{snapshot::DryRunSnapshotV1, MemberHostInputsV1},
    plan_rebuild::{
        tests::{admission_of, installed, store_file, Change, Fixture},
        ResumeRefusalV1,
    },
    records::{
        ConsentRefsV1, ForkRequestV1, InterventionRequestV1, MemberResultV1, MemberStateV1,
        ParentCutV1, TerminalMarkerV1,
    },
    run::{DeclaredGenerationV1, FailureAnswerV1, FailureCodeV1, StepFailureV1},
    timelines::{actor_results_root, CounterfactualTimelinesV1},
    worker::{ClaimEndV1, ConsentStopV1},
};
use crate::installed_profiles::tests::{Deployment, Row, LOCAL};
use crate::launch_composition::LaunchPluginIdsV1;
use crate::PositiveRegistrationV1;

/// The claim's acting entity, which is also the room's participant.
const ENTITY: u128 = 0x52;
const LOCAL_PROFILE: &str = "deterministic-local-v1";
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
    model: Option<ModelClosureV1>,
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

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        self.0.model
    }
}

struct TestRegistries(Arc<Script>);

impl ForkRegistryPortV1 for TestRegistries {
    fn fork_registry(&self, _: ClaimRefV1<'_>, _: &[RoomParticipantV1]) -> Option<ForkRegistryV1> {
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

fn execution_profile(profile_id: &str) -> ExecutionProfileV1 {
    let bytes = must(draft_execution_profile_bytes_v1(profile_id));
    must(ExecutionProfileV1::from_canonical_cbor(&bytes))
}

fn trust_policy() -> TrustPolicySnapshotV1 {
    let bytes = must(draft_trust_policy_snapshot_bytes_v1());
    must(TrustPolicySnapshotV1::from_canonical_cbor(&bytes))
}

/// The Local bindings an admission checks against the host's real records.
fn real_bindings(admitted: &mut AdmittedInputsV1) {
    bind_profile(admitted, LOCAL_PROFILE);
}

/// [`real_bindings`] under the profile `profile_id`.
fn bind_profile(admitted: &mut AdmittedInputsV1, profile_id: &str) {
    let bindings = &mut admitted.bindings;
    bindings.parent_cut_tick = 0;
    bindings.execution_profile = must(PlanExecutionProfileRefV1::from_execution_profile_v1(
        &execution_profile(profile_id),
    ));
    bindings.trust_policy = must(PlanTrustPolicyRefV1::from_trust_policy_snapshot_v1(
        &trust_policy(),
    ));
    bindings.classification_bundle_digest = *factual_classification_bundle_digest().as_bytes();
    admitted.schema_ids = vec![vec![factual_event_schema_id(EVENT)]; 2];
}

/// The inputs the test commits under, with the one field its Intervention
/// sets.
struct TestInputs(AdmittedInputsV1, &'static str);

impl MemberInputsPortV1 for TestInputs {
    fn member_inputs(&self, _: ClaimRefV1<'_>, _: u8) -> Option<MemberInputsV1> {
        Some(MemberInputsV1 {
            admission: admission_of(self.0.clone(), self.1),
            host: MemberHostInputsV1 {
                execution_profile: execution_profile(&self.0.bindings.execution_profile.profile_id),
                trust_policy: trust_policy(),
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
    /// The `SQLite` store and its directory; a `Memory` lab has none.
    store: Option<(tempfile::TempDir, String)>,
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

/// One claim of `request` naming `consent_refs`, committed over `sources`,
/// with the inputs its member is admitted under.
fn committed_claim(
    sources: Sources,
    request: CommitRequestV1,
    bindings: Change,
    consent_refs: ConsentRefsV1,
) -> (Fixture, AdmittedInputsV1) {
    let mut admitted = installed(&sources);
    bindings(&mut admitted);
    let claim = ReplayClaimV1::Exact;
    let changes: &[Change] = &[bindings];
    let fixture = Fixture::consenting(sources, request, claim, changes, consent_refs);
    (fixture, admitted)
}

/// A Gateway over the provisioned Local store at `path`, its router and the
/// actor's session.
async fn served(path: &str) -> TestResult<(Gateway, Router, Value)> {
    let store = StoreConfig::Sqlite {
        path: path.to_owned(),
    };
    let mode =
        crate::mode_profile::test_binding(crate::mode_profile::GatewayModeProfileIdV1::Local, []);
    let mut host = crate::mode_profile::test_attach_host(fork_host(store), &mode);
    let authorization =
        load_host_local_principal(&mut host, &mode)?.ok_or("a provisioned store recomposes")?;
    let gateway =
        crate::gateway_with_erasure_host_and_authorization(host, [entity()], authorization)?;
    let app = app_of(gateway.clone());
    let session = session_of(&app, entity()).await?;
    Ok((gateway, app, session))
}

/// The room and grant consents a session of the store at `path` lists, and the
/// reference its grant consent is revoked with.
async fn session_consents(path: &str) -> TestResult<(ConsentRefsV1, Value)> {
    let (gateway, app, session) = served(path).await?;
    drop(app);
    must(gateway.shutdown().await);
    drop(gateway);
    let consent_ref = |index: usize| session["consents"][index]["consent_ref"].clone();
    let consent = |index: usize| -> TestResult<Ulid> {
        let text = consent_ref(index);
        Ok(Ulid::from_string(text.as_str().ok_or("no consent")?)?)
    };
    let consent_refs = ConsentRefsV1 {
        room: consent(0)?,
        grant: consent(1)?,
    };
    Ok((consent_refs, consent_ref(1)))
}

async fn lab_of(participants: Vec<RoomParticipantV1>) -> TestResult<Lab> {
    let (directory, path) = store_file();
    let store = StoreConfig::Sqlite { path: path.clone() };
    let mut sources = Sources::of(fork_host(store.clone()), participants);
    // The claim names the consents of the store's own session, so the store is
    // provisioned and served before the claim is committed.
    sources.host = fork_host(StoreConfig::Memory);
    provision_consented(&path, &actor_provision()?)?;
    let (consent_refs, consent_ref) = session_consents(&path).await?;
    let mode =
        crate::mode_profile::test_binding(crate::mode_profile::GatewayModeProfileIdV1::Local, []);
    sources.host = crate::mode_profile::test_attach_host(fork_host(store), &mode);
    let (fixture, admitted) = committed_claim(sources, request(), real_bindings, consent_refs);
    let Fixture {
        sources,
        committed,
        entity: claim_entity,
    } = fixture;
    drop(sources);
    let (gateway, app, _) = served(&path).await?;
    Ok(Lab {
        claim: Arc::new(StoredClaimV1 {
            claim_event_id: committed.claim_event_id,
            entity: claim_entity,
            record: committed.claim,
        }),
        consent_ref,
        gateway,
        app,
        admitted,
        timelines: Arc::default(),
        store: Some((directory, path)),
    })
}

/// A [`lab`] over a `Memory` store, which cannot be provisioned: its consents
/// are pinned in the Gateway, so it serves no session to revoke them in.
fn memory_lab() -> TestResult<Lab> {
    let participants = vec![participant(ENTITY, RoomParticipantKindV1::Persona)];
    let sources = Sources::of(fork_host(StoreConfig::Memory), participants);
    pinned_lab(sources, request(), real_bindings)
}

/// A lab whose Gateway pins the consents of its one claim of `request` over
/// `sources`.
fn pinned_lab(sources: Sources, request: CommitRequestV1, bindings: Change) -> TestResult<Lab> {
    // The consents `pinned_consented` holds.
    let consent_refs = ConsentRefsV1 {
        room: Ulid::from(21_u128),
        grant: Ulid::from(22_u128),
    };
    let (fixture, admitted) = committed_claim(sources, request, bindings, consent_refs);
    let Fixture {
        sources,
        committed,
        entity: claim_entity,
    } = fixture;
    let mut gateway = Gateway::unprotected_for_harness(sources.host)?;
    gateway.authorization = Some(Arc::new(pinned_consented()));
    Ok(Lab {
        claim: Arc::new(StoredClaimV1 {
            claim_event_id: committed.claim_event_id,
            entity: claim_entity,
            record: committed.claim,
        }),
        consent_ref: Value::Null,
        app: app_of(gateway.clone()),
        gateway,
        admitted,
        timelines: Arc::default(),
        store: None,
    })
}

impl Lab {
    fn setup(&self, script: Script) -> Arc<MemberRunSetupV1> {
        Arc::new(MemberRunSetupV1 {
            registries: Arc::new(TestRegistries(Arc::new(script))),
            inputs: Arc::new(TestInputs(self.admitted.clone(), FIELD)),
            timelines: Arc::clone(&self.timelines),
            tick_budget: NonZeroU64::MIN,
        })
    }

    fn ports(&self, script: Script) -> GatewayClaimRunV1<'_> {
        GatewayClaimRunV1::new(
            &self.gateway,
            Arc::clone(&self.claim),
            ParentCheckV1::Skip,
            self.setup(script),
        )
    }

    fn member(&self, script: Script) -> GatewayMemberPortsV1<'_> {
        self.ports(script).member_ports(0)
    }

    /// Create the member's Fork, close the store, then serve it and a copy of
    /// it, so both derive the same identities and digests from what it holds.
    async fn forked_twins(self) -> TestResult<[Self; 2]> {
        {
            let mut member = self.member(Script::default());
            must(member.fork_step().await);
            drop(member);
        }
        must(self.gateway.shutdown().await);
        drop(self.gateway);
        drop(self.app);
        let (directory, path) = self.store.ok_or("a SQLite lab")?;
        let (copy_directory, copy) = store_file();
        for suffix in ["", "-wal"] {
            let from = format!("{path}{suffix}");
            if std::path::Path::new(&from).exists() {
                std::fs::copy(from, format!("{copy}{suffix}"))?;
            }
        }
        let mut twins = Vec::new();
        for store in [(directory, path), (copy_directory, copy)] {
            let (gateway, app, _) = served(&store.1).await?;
            twins.push(Self {
                gateway,
                app,
                claim: Arc::clone(&self.claim),
                admitted: self.admitted.clone(),
                consent_ref: self.consent_ref.clone(),
                timelines: Arc::default(),
                store: Some(store),
            });
        }
        twins.try_into().map_err(|_| "two twins".into())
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

/// Run the whole claim over `ports` and give the result of its one member.
async fn marked_result(mut ports: GatewayClaimRunV1<'_>, claim: Ulid) -> MemberResultV1 {
    let work = HostWorkV1::Counterfactual {
        claim_event_id: claim,
        members: 1,
    };
    let outcome = ClaimDispatcherV1::<NoReplay>::new(None)
        .run(work, &mut ports, &mut NoPause)
        .await;
    assert_eq!(outcome, ClaimOutcomeV1::Marked);
    let written = must(ports.written_results().await);
    assert_eq!(written.len(), 1);
    must(written.into_iter().next().ok_or("no result"))
}

/// Run the whole claim over `ports` and check its one member completed.
async fn assert_marked_complete(ports: GatewayClaimRunV1<'_>, claim: Ulid) -> MemberResultV1 {
    let result = marked_result(ports, claim).await;
    let state = (result.state, result.fork_generation);
    assert_eq!(state, (MemberStateV1::Complete, Some(1)));
    assert!(result.suffix_digest.is_some());
    result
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
    sealed(lab, 0).await.result_digest
}

/// The result of the committed member `index`, resumed on fresh ports.
async fn sealed(lab: &Lab, index: u8) -> CounterfactualResultV1 {
    let mut ports = lab.ports(Script::default());
    must(ports.held_member(index).await);
    let mut member = ports.member_ports(index);
    drop(ports);
    must(member.rebuild_step().await);
    assert!(!member.input_erased().await);
    must(member.load_receipt(1).await);
    let mut outcome = must(member.suffix_step().await);
    if let SuffixOutcomeV1::Paused { .. } = outcome {
        outcome = must(member.suffix_step().await);
    }
    // One row a call, so the check takes many commands.
    member.read_graph_in(1);
    let mut calls = 1;
    while must(member.verify_recorded_graph().await) == RecordedGraphCheckV1::Unfinished {
        calls += 1;
    }
    assert!(calls > 1);
    drop(member);
    let result = match outcome {
        SuffixOutcomeV1::Completed(result) => Some(result),
        _ => None,
    };
    must(result.ok_or("the suffix did not complete"))
}

/// The rebuild finds the member's Fork by its receipt and hides it, and the
/// worker runs the claim to its marker.
async fn assert_worker_marks(lab: Lab) -> TestResult {
    {
        let mut member = lab.member(Script::default());
        must(member.fork_step().await);
        drop(member);
    }
    let child = lab.child().ok_or("a forked member")?;
    let worker = start(&lab.gateway, true, Arc::default()).await?;
    assert!(lab.gateway.hidden_from_clients(child));
    let marked = until_marked(&lab.gateway, 1).await;
    worker.stop().await;
    assert_eq!(marked, [lab.claim.claim_event_id]);
    let results = results_of(&lab.gateway, &lab.claim).await;
    let [result] = results.as_slice() else {
        return Err("one result".into());
    };
    assert_eq!(result.state, MemberStateV1::Failed);
    assert_eq!(result.timeline_id, Some(child.inner()));
    let code = result.failure.as_ref().map(|failure| failure.code.as_str());
    assert_eq!(code, Some("incompatible-profile"));
    lab.close().await
}

#[tokio::test]
async fn the_worker_runs_a_committed_claim_to_its_marker() -> TestResult {
    assert_worker_marks(lab().await?).await?;
    assert_worker_marks(memory_lab()?).await
}

#[tokio::test]
async fn a_claim_runs_its_member_to_completion() -> TestResult {
    assert_runs_to_completion(lab().await?).await?;
    assert_runs_to_completion(memory_lab()?).await
}

async fn assert_runs_to_completion(lab: Lab) -> TestResult {
    assert_eq!(lab.child(), None);
    assert_marked_complete(lab.ports(Script::default()), lab.claim.claim_event_id).await;
    assert!(lab.child().is_some());
    let marker = TerminalMarkerV1 {
        claim_event_id: lab.claim.claim_event_id,
        state: MemberStateV1::Complete,
        code: None,
    };
    assert_eq!(stored_markers(&lab.gateway).await, [marker]);
    lab.close().await
}

/// Every terminal marker the host requests Timeline holds.
async fn stored_markers(gateway: &Gateway) -> Vec<TerminalMarkerV1> {
    let scanned = gateway
        .store
        .run_on_host(|host| scan_requests(host).map(|scan| scan.events))
        .await;
    let events = must(must(scanned).ok_or("no erasure host"));
    must(events)
        .iter()
        .filter(|event| event.event_type.as_str() == TERMINAL_EVENT_TYPE)
        .map(|event| must(TerminalMarkerV1::from_payload(event.payload.as_slice())))
        .collect()
}

/// The Drivers of a Fork draft about the acting entity and an unrelated agent.
#[tokio::test]
async fn a_room_with_an_unrelated_agent_runs_its_member_to_completion() -> TestResult {
    let lab = lab_of(vec![
        participant(ENTITY, RoomParticipantKindV1::Persona),
        participant(ENTITY + 1, RoomParticipantKindV1::Agent),
    ])
    .await?;
    assert_marked_complete(lab.ports(Script::default()), lab.claim.claim_event_id).await;
    lab.close().await
}

/// A restart in the middle of the final check loses what the check had read.
/// It starts again and passes, and a request is answered between two of its
/// commands.
#[tokio::test]
async fn a_final_check_restarted_midway_passes_again() -> TestResult {
    let lab = lab().await?;
    {
        let mut first = lab.member(Script::default());
        admit(&mut first).await;
        while let SuffixOutcomeV1::Paused { .. } = must(first.suffix_step().await) {}
        first.read_graph_in(1);
        let unfinished = Ok(RecordedGraphCheckV1::Unfinished);
        assert_eq!(first.verify_recorded_graph().await, unfinished);
        assert!(lab.gateway.store.root_count(64).await.is_ok());
        assert_eq!(first.verify_recorded_graph().await, unfinished);
        drop(first);
    }
    resume(&lab).await;
    lab.close().await
}

#[tokio::test]
async fn a_member_restarted_mid_suffix_seals_one_result() -> TestResult {
    assert_one_result_after_restarts(lab().await?).await?;
    assert_one_result_after_restarts(memory_lab()?).await
}

async fn assert_one_result_after_restarts(lab: Lab) -> TestResult {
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
async fn a_restart_mid_suffix_seals_what_an_uninterrupted_run_seals() -> TestResult {
    let [straight, restarted] = lab().await?.forked_twins().await?;
    let claim = straight.claim.claim_event_id;
    let uninterrupted = assert_marked_complete(straight.ports(Script::default()), claim).await;
    {
        let mut first = restarted.member(Script::default());
        admit(&mut first).await;
        let paused = SuffixOutcomeV1::Paused {
            committed_through_tick: 2,
        };
        assert_eq!(first.suffix_step().await, Ok(paused));
        drop(first);
    }
    let resumed = assert_marked_complete(restarted.ports(Script::default()), claim).await;
    assert_eq!(resumed.suffix_digest, uninterrupted.suffix_digest);
    straight.close().await?;
    restarted.close().await
}

/// The result of a member whose Fork exists keeps it, whether the process
/// stopped before writing it or not.
#[tokio::test]
async fn a_fork_that_cannot_open_is_kept_across_a_crash() -> TestResult {
    assert_fork_kept_across_a_crash(lab().await?).await?;
    assert_fork_kept_across_a_crash(memory_lab()?).await
}

async fn assert_fork_kept_across_a_crash(lab: Lab) -> TestResult {
    let refusing = || Script {
        refuse_history: true,
        ..Script::default()
    };
    let claim = lab.claim.claim_event_id;
    {
        // The run ends and the process stops before its result is written.
        let mut member = lab.member(refusing());
        let unwritten = run_member(&mut member, &mut NoPause, claim, 0, None).await;
        drop(member);
        let written = marked_result(lab.ports(refusing()), claim).await;
        let child = must(lab.child().ok_or("no Fork"));
        assert_eq!(written.timeline_id, Some(child.inner()));
        assert_eq!(unwritten, MemberOutcomeV1::Ended(written));
        // A restarted member that only holds the Fork checks it too.
        let mut ports = lab.ports(Script::default());
        must(ports.held_member(0).await);
        let mut member = ports.member_ports(0);
        drop(ports);
        assert_eq!(member.fork_child(), Some(child.inner()));
        assert!(!member.input_erased().await);
        lab.freeze(child).await?;
        assert!(member.input_erased().await);
        drop(member);
    }
    lab.close().await
}

#[tokio::test]
async fn a_poisoned_host_is_seen_by_the_members_probe() -> TestResult {
    let lab = lab().await?;
    {
        let mut member = lab.member(Script::default());
        must(member.fork_step().await);
        let child = must(lab.child().ok_or("no Fork"));
        let poisoned = lab
            .gateway
            .store
            .run_on_host(move |host| poison(host, child))
            .await;
        assert!(matches!(poisoned, Ok(Some(()))));
        assert!(member.host_poisoned().await);
        drop(member);
    }
    // A poisoned host does not close cleanly.
    drop(lab.gateway.shutdown().await);
    drop(lab);
    Ok(())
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
        let incomplete = StepFailureV1::Terminal(FailureAnswerV1::Code {
            code: FailureCodeV1::CounterfactualIncomplete,
            retryable: false,
        });
        let declared_again = member.declare(&read.snapshot).await.map(drop);
        assert_eq!(declared_again, Err(incomplete));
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
        let read = must(opened.guarded_read(false).await);
        let declared = must(opened.declare(&read.snapshot).await);
        must(opened.publish(&declared, read.revocation_epoch).await);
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
        let root = actor_results_root(lab.claim.record.actor_entity_id, 1);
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
            ..Script::default()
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

/// The declared facts and read epoch of a member that may run, which the
/// steps after the dry run take.
async fn declared_facts() -> TestResult<(Arc<DeclaredGenerationV1>, u64)> {
    let lab = lab().await?;
    let facts = {
        let mut member = lab.member(Script::default());
        must(member.fork_step().await);
        let read = must(member.guarded_read(false).await);
        let declared = must(member.declare(&read.snapshot).await);
        drop(member);
        (declared, read.revocation_epoch)
    };
    lab.close().await.map(|()| facts)
}

#[tokio::test]
async fn every_guarded_step_checks_that_no_participant_is_a_person() -> TestResult {
    let (declared, epoch) = declared_facts().await?;
    let person = lab_of(vec![
        participant(ENTITY, RoomParticipantKindV1::Agent),
        participant(ENTITY + 1, RoomParticipantKindV1::Persona),
    ])
    .await?;
    {
        let known = GuardFailureV1::Consent(ConsentStopV1::ParticipantIsPerson);
        let at = pos_core::ForkGenerationV1 {
            fork: TimelineId::new(),
            generation: 1,
        };
        let mut member = GatewayMemberPortsV1::new(
            &person.gateway,
            Arc::clone(&person.claim),
            0,
            Some(at),
            None,
            ClaimRoomV1::default(),
            person.setup(Script::default()),
        );
        assert_eq!(member.guarded_read(false).await.map(drop), Err(known));
        assert_eq!(member.publish(&declared, epoch).await, Err(known));
        let admitted = member.admit(&declared, epoch).await;
        assert_eq!(admitted.map(drop), Err(known));
        let pending = CounterfactualPendingCommitV1 {
            generation: at,
            invalidation_digest: Hash::from_bytes([1; 32]),
        };
        let resolved = member.resolve_pending(pending).await;
        assert_eq!(resolved.map(drop), Err(known));
        assert_eq!(
            member.rebuild_step().await,
            Err(ResumeStepRefusalV1::Guard(known))
        );
        assert_eq!(
            member.load_receipt(1).await,
            Err(ResumeStepRefusalV1::Guard(known))
        );
        assert_eq!(member.suffix_step().await.map(drop), Err(known));
        assert_eq!(member.verify_recorded_graph().await, Err(known));
        drop(member);
    }
    person.close().await
}

#[tokio::test]
async fn a_member_with_inputs_and_no_registry_is_not_installed() -> TestResult {
    let lab = memory_lab()?;
    let setup = Arc::new(MemberRunSetupV1 {
        registries: Arc::new(UninstalledMemberPortsV1),
        inputs: Arc::new(TestInputs(lab.admitted.clone(), FIELD)),
        timelines: Arc::clone(&lab.timelines),
        tick_budget: NonZeroU64::MIN,
    });
    let claim = Arc::clone(&lab.claim);
    let mut ports = GatewayClaimRunV1::new(&lab.gateway, claim, ParentCheckV1::Skip, setup);
    let mut member = ports.member_ports(0);
    drop(ports);
    let not_installed = FailureAnswerV1::Code {
        code: FailureCodeV1::IncompatibleProfile,
        retryable: false,
    };
    assert_eq!(
        member.fork_step().await,
        Err(ForkRefusalV1::Check(not_installed))
    );
    drop(member);
    lab.close().await
}

/// The member's Driver names a local model under a deterministic profile that
/// admits no environment, so only the profile's admission of models refuses the
/// Fork.
#[tokio::test]
async fn a_member_whose_model_the_profile_does_not_admit_is_refused() -> TestResult {
    let lab = memory_lab()?;
    let incompatible = FailureAnswerV1::Code {
        code: FailureCodeV1::IncompatibleProfile,
        retryable: false,
    };
    {
        let mut member = lab.member(Script {
            model: Some(ModelClosureV1::Local {
                mac1: Hash::from_bytes([1; 32]),
                mee1: Hash::from_bytes([2; 32]),
            }),
            ..Script::default()
        });
        assert_eq!(
            member.fork_step().await,
            Err(ForkRefusalV1::Check(incompatible))
        );
        drop(member);
        let mut unnamed = lab.member(Script::default());
        must(unnamed.fork_step().await);
        drop(unnamed);
    }
    lab.close().await
}

/// The `society` participant of the area lab.
const SOCIETY_ENTITY: u128 = ENTITY + 7;

/// A Fork of three Ticks that sets area A of the society at the first.
fn area_request() -> CommitRequestV1 {
    let mut request = request();
    if let CommitRequestV1::Fork(fork) = &mut request {
        fork.interventions = vec![InterventionRequestV1 {
            effective_tick: 1,
            ordinal: 0,
            target_entity_id: Ulid::from(SOCIETY_ENTITY),
            field: SocietyArea::A.intervention_field().to_owned(),
            value_micro: 250_000,
            rationale: None,
        }];
    }
    request
}

fn area_bindings(admitted: &mut AdmittedInputsV1) {
    real_bindings(admitted);
    admitted.bindings.unknown_edge_policy = UnknownEdgePolicyV1::FullSuffixFromCut;
    admitted.schema_ids = vec![vec![SocietyArea::A.intervention_schema_id()]];
}

/// A Gateway over `host` whose Principal consents as [`pinned_consented`] does.
fn consented_gateway(host: ErasureExecutionHostV1) -> TestResult<Gateway> {
    let mut gateway = Gateway::unprotected_for_harness(host)?;
    gateway.authorization = Some(Arc::new(pinned_consented()));
    Ok(gateway)
}

/// The release launch composition runs a member on a `Memory` store, which
/// serves no route that needs a provisioned Principal.
#[tokio::test]
async fn the_launch_composition_runs_the_society_areas_over_memory() -> TestResult {
    let participants = vec![
        participant(ENTITY, RoomParticipantKindV1::Persona),
        participant(SOCIETY_ENTITY, RoomParticipantKindV1::Society),
    ];
    let sources = Sources::of(fork_host(StoreConfig::Memory), participants);
    // The consents `pinned_consented` holds.
    let consent_refs = ConsentRefsV1 {
        room: Ulid::from(21_u128),
        grant: Ulid::from(22_u128),
    };
    let mut admitted = installed(&sources);
    area_bindings(&mut admitted);
    let claim = ReplayClaimV1::Exact;
    let changes: &[Change] = &[area_bindings];
    let fixture = Fixture::consenting(sources, area_request(), claim, changes, consent_refs);
    let Fixture {
        sources,
        committed,
        entity: claim_entity,
    } = fixture;
    let gate = sources.host.containment_gate();
    let deployment = Deployment::provisioned(LOCAL).map_err(|error| error.to_string())?;
    let live = Row::LiveLocal;
    pos_runtime::install_test_host_execution_profile_v1(
        live.profile_id(),
        LOCAL,
        deployment.bytes(live).to_vec(),
    );
    let tuples = deployment.tuples(&Row::ALL);
    let (gateway, launched) = consented_gateway(sources.host)?
        .with_table_profiles(&tuples, &deployment.path(), LOCAL, None)
        .composing_serve(
            LaunchPluginIdsV1::fresh(),
            PositiveRegistrationV1::Allowed,
            &[],
            live.profile_id(),
            gate,
        );
    let claim = Arc::new(StoredClaimV1 {
        claim_event_id: committed.claim_event_id,
        entity: claim_entity,
        record: committed.claim,
    });
    let timelines: Arc<RwLock<CounterfactualTimelinesV1>> = Arc::default();
    let setup = Arc::new(MemberRunSetupV1 {
        registries: Arc::new(launched.ok_or("the launch composition did not register")?),
        inputs: Arc::new(TestInputs(admitted, SocietyArea::A.intervention_field())),
        timelines: Arc::clone(&timelines),
        tick_budget: NonZeroU64::MIN,
    });
    let claim_event_id = claim.claim_event_id;
    let result = assert_marked_complete(
        GatewayClaimRunV1::new(&gateway, claim, ParentCheckV1::Skip, setup),
        claim_event_id,
    )
    .await;
    let fork = TimelineId::from_ulid(result.timeline_id.ok_or("no Fork")?);
    let events = gateway
        .store
        .run_on_host(move |host| {
            host.read_fenced(|reads| {
                let bounds = EventReadBounds::new(1_024, 64, 1, usize::MAX);
                reads.read_bounded(fork, SeqRange::all(), bounds)
            })
        })
        .await;
    let values = must(must(events).ok_or("no erasure host"));
    let read = must(values)
        .iter()
        .filter(|event| event.entity == EntityId::from_ulid(Ulid::from(SOCIETY_ENTITY)))
        .map(|event| {
            must(decode_signal(event.payload.as_slice()))
                .value
                .to_bits()
        })
        .collect::<Vec<_>>();
    let expected = [
        [0.25, 0.0, 0.0],
        [0.25, 0.125, 0.0],
        [0.25, 0.125, 0.093_75],
    ]
    .concat()
    .into_iter()
    .map(f64::to_bits)
    .collect::<Vec<_>>();
    assert_eq!(read, expected);
    must(gateway.shutdown().await);
    drop(gateway);
    Ok(())
}
