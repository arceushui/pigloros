//! The society areas on the release launch composition: Forks of a factual
//! Timeline that holds one simulated action and no Tick, over the public routes
//! and the test profile seam, with each member run to its result.

use std::num::NonZeroU64;

use pos_core::{
    ArtifactClaimInputV1, ArtifactDataClassV1, ArtifactOptionalityV1, ArtifactStateV1,
    ArtifactTransitionRuleV1, EntityId, ErasureArtifactClassV1, ErasureReferenceV1,
    ErasureReplayClaimV1, EventId, EventReadBounds, RegisteredArtifactV1, ReplayClaimEvaluationV1,
    ReplayClaimEvaluatorV1, SeqRange,
};
use pos_plugin_society::{decode_signal, SocietyArea, SOCIETY_AREA_DRIVER_ORDER_V1};
use pos_runtime::{ErasureCoordinatorAuthorityV1, ErasureCoordinatorCompositionV1, PluginRegistry};
use pos_time::counterfactual::dependency_graph::DependencyGraphBoundsV1;

use super::*;
use crate::{
    decision_preview::tests::served_in,
    executor::{
        counterfactual::{
            claim_ports::{
                member::{
                    ForkRegistryPortV1, ForkRegistryV1, MemberInputsPortV1, MemberInputsV1,
                    MemberRunSetupV1,
                },
                GatewayClaimRunV1, StoredClaimV1,
            },
            claim_records::ParentCheckV1,
            claim_run::{
                ClaimDispatcherV1, ClaimOutcomeV1, ClaimRunPortsV1, ClaimStorePortsV1, HostWorkV1,
                ReplayHandlerV1,
            },
            commit::sources::tests::must,
            member_run::{BackoffV1, MemberPortsV1, SuffixOutcomeV1},
            member_steps::MemberHostInputsV1,
            rebuild::{HostClaimV1, HostClassificationV1},
            records::{MemberResultV1, MemberStateV1},
        },
        decision_preview::tests::{actor, entity, ACTOR, SOCIETY},
    },
    installed_profiles::tests::{AIR_GAPPED, VERIFIED_CLOSURE},
    launch_composition::{
        tests::{move_of, provision_body, BODY},
        InstalledLaunchV1, LaunchPluginIdsV1,
    },
    local_fork_service::tests::ForkTestAuthority,
    local_principal::local_gateway_serving,
    mode_profile::{test_attach_host, test_binding, GatewayModeProfileIdV1},
    simulated_action::{factual_timeline_id, SimulatedActionRequestV1},
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    PositiveRegistrationV1,
};

const OPERATIONS: [GatewayOperationV1; 6] = [
    GatewayOperationV1::SUBMIT_WORLD_ACTION,
    GatewayOperationV1::CREATE_FORK,
    GatewayOperationV1::READ_FORK,
    GatewayOperationV1::CREATE_ENSEMBLE,
    GatewayOperationV1::READ_ENSEMBLE,
    GatewayOperationV1::READ_EVENTS,
];

/// The published Events of an ordinary Fork of the society.
const FORK_EVENTS: &str =
    include_str!("../../../../../contracts/gateway/v1/examples/events-counterfactual-fork.json");

/// An Intervention as its first Tick of the Fork, counted from 1, its field and
/// its value.
type Set = (u64, &'static str, i64);

/// The Tick of the factual cut: the simulated action is the one factual Tick,
/// so the Fork's first Tick is the next one.
const CUT_TICK: u64 = 1;

/// The three area values of one Fork Tick, as bits.
type Tick = [u64; 3];

/// One Event of a Fork: its type, entity and payload.
type Emitted = (String, EntityId, Vec<u8>);

const ORDINARY: [Set; 1] = [(1, "signal_a", 250_000)];
const ADVERSARIAL: [Set; 1] = [(1, "signal_a", -750_000)];

fn ticks<const N: usize>(values: [[f64; 3]; N]) -> Vec<Tick> {
    values.iter().map(|tick| tick.map(f64::to_bits)).collect()
}

/// One execution mode and the profiles it installs.
#[derive(Clone, Copy)]
struct Mode {
    id: GatewayModeProfileIdV1,
    scope: pos_conformance::DeploymentScopeV1,
    live: Row,
    strict: Row,
}

const LOCAL_MODE: Mode = Mode {
    id: GatewayModeProfileIdV1::Local,
    scope: LOCAL,
    live: Row::LiveLocal,
    strict: Row::DeterministicLocal,
};

const AIR_GAPPED_MODE: Mode = Mode {
    id: GatewayModeProfileIdV1::AirGapped,
    scope: AIR_GAPPED,
    live: Row::LiveAirGapped,
    strict: Row::DeterministicAirGapped,
};

/// The installed launch composition as the member run takes it.
struct Registries(Arc<InstalledLaunchV1>);

impl ForkRegistryPortV1 for Registries {
    fn fork_registry(
        &self,
        claim: ClaimRefV1<'_>,
        participants: &[RoomParticipantV1],
    ) -> Option<ForkRegistryV1> {
        self.0.fork_registry(claim, participants)
    }
}

struct Inputs {
    admitted: AdmittedInputsV1,
    execution_profile: ExecutionProfileV1,
    trust_policy: TrustPolicySnapshotV1,
}

impl MemberInputsPortV1 for Inputs {
    fn member_inputs(&self, _: ClaimRefV1<'_>, _: u8) -> Option<MemberInputsV1> {
        Some(MemberInputsV1 {
            admitted: self.admitted.clone(),
            host: MemberHostInputsV1 {
                execution_profile: self.execution_profile.clone(),
                trust_policy: self.trust_policy.clone(),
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
async fn run_claim(mut ports: GatewayClaimRunV1<'_>, claim: Ulid) -> TestResult<MemberResultV1> {
    let work = HostWorkV1::Counterfactual {
        claim_event_id: claim,
        members: 1,
    };
    let outcome = ClaimDispatcherV1::<NoReplay>::new(None)
        .run(work, &mut ports, &mut NoPause)
        .await;
    assert_eq!(outcome, ClaimOutcomeV1::Marked);
    Ok(must(ports.written_results().await)
        .into_iter()
        .next()
        .ok_or("no member result")?)
}

/// The host of the store at `directory`, attached to its mode binding, under
/// an authority that admits Forks, which the closed composition refuses.
fn reopened(directory: &tempfile::TempDir, mode: Mode) -> TestResult<ErasureExecutionHostV1> {
    let authority: Arc<dyn ErasureCoordinatorAuthorityV1> = Arc::new(ForkTestAuthority::default());
    let coordinator = ErasureReferenceV1::from_digest([30; 32]);
    let mut host = open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: store_path(directory)?,
        },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::new(authority, coordinator)?,
    )?;
    // The stored revisions are person rows, which a host opens only with a
    // key file.
    host.assign_test_person_key(actor()?)?;
    Ok(test_attach_host(host, &test_binding(mode.id, [])))
}

/// A served Gateway with the release launch composition over one store.
struct Town {
    directory: tempfile::TempDir,
    deployment: Deployment,
    mode: Mode,
    gateway: Gateway,
    launch: Arc<InstalledLaunchV1>,
    request: PreviewRequestV1,
    preview_id: EventId,
}

/// The release composition of the store at `directory` under the Plugin ids
/// `ids`, with the installed launch composition when every entry registered.
fn composed(
    directory: &tempfile::TempDir,
    mode: Mode,
    deployment: &Deployment,
    ids: LaunchPluginIdsV1,
) -> TestResult<(Gateway, Option<InstalledLaunchV1>)> {
    let binding = test_binding(mode.id, []);
    let tuples = deployment.tuples(&Row::ALL);
    let mut launched = None;
    let gateway = local_gateway_serving(
        reopened(directory, mode)?,
        None,
        &binding,
        |gateway, bodies, gate| {
            let profile_id = binding.registration_profile_id();
            let closure = Some(VERIFIED_CLOSURE);
            let (gateway, installed) = gateway
                .with_table_profiles(&tuples, &deployment.path(), mode.scope, closure)
                .composing_serve(
                    ids,
                    PositiveRegistrationV1::Allowed,
                    bodies,
                    profile_id,
                    gate,
                );
            launched = installed;
            gateway
        },
    )?;
    Ok((gateway, launched))
}

/// The room revision `request` names.
fn room_of(request: &PreviewRequestV1) -> RoomRevisionRefV1 {
    RoomRevisionRefV1 {
        room_id: request.scenario_room.id,
        revision: request.scenario_room.revision.get(),
        provenance_digest: request.scenario_room.digest,
    }
}

/// `gateway` with the admission inputs of the areas its action registry
/// declares, for the room `request` names.
async fn admitting_areas(
    gateway: Gateway,
    mode: Mode,
    request: &PreviewRequestV1,
) -> TestResult<Gateway> {
    let room = room_of(request);
    let mut inputs = on_host(&gateway, move |host| Ok(installed_for(host, &room))).await?;
    mode.strict
        .profile_id()
        .clone_into(&mut inputs.bindings.execution_profile.profile_id);
    inputs.targets = gateway
        .action_registry
        .declared_intervention_targets()
        .into_iter()
        .map(|target| (target.target_schema_id, target.target_field))
        .collect();
    inputs.tick_events = 3;
    Ok(gateway.with_admission_inputs_for_test(Arc::new(Installed(inputs)), true))
}

impl Town {
    /// A store whose factual Timeline holds one simulated action and no Tick,
    /// served under `full-suffix-from-cut`.
    async fn new(mode: Mode) -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        let deployment = Deployment::provisioned_with(mode.scope, "full-suffix-from-cut")?;
        let grant = LocalConsentGrantDraftV1 {
            purpose: "operation".to_owned(),
            data_categories: vec!["fork".to_owned(), "ensemble".to_owned()],
            export_permitted: true,
            fork_permitted: true,
        };
        let catalogue = (
            &ReleaseActionCatalogueV1 { registers: false }
                as &dyn crate::simulated_action::InstalledActionCatalogueV1,
            &[] as &[EntityId],
        );
        let served = served_in(mode.id, &directory, &OPERATIONS, catalogue, None, grant).await?;
        let request = PreviewRequestV1 {
            profile_id: mode.strict.profile_id().to_owned(),
            ..seed(&served).await?
        };
        served.gateway.shutdown().await?;
        drop(served);
        provision_body(&mut reopened(&directory, mode)?)?;
        pos_runtime::install_test_host_execution_profile_v1(
            mode.live.profile_id(),
            mode.scope,
            deployment.bytes(mode.live).to_vec(),
        );
        let ids = LaunchPluginIdsV1::fresh();
        let (gateway, launched) = composed(&directory, mode, &deployment, ids)?;
        let launch = Arc::new(launched.ok_or("the launch composition did not register")?);
        let permit = preview_permit(&gateway).await?;
        let preview_id = gateway
            .create_decision_preview(permit, "preview", request.clone())
            .await
            .map_err(failed)?
            .preview_id;
        let action = SimulatedActionRequestV1 {
            preview_id,
            idempotency_key: "action".to_owned(),
            proposal: move_of(actor()?, BODY, 1)?,
            observed_seq: 0,
        };
        gateway
            .submit_simulated_action(action)
            .await
            .map_err(failed)?;
        let gateway = admitting_areas(gateway, mode, &request).await?;
        Ok(Self {
            directory,
            deployment,
            mode,
            gateway,
            launch,
            request,
            preview_id,
        })
    }

    /// The answer of `POST /v1/decision-previews/{preview_id}/forks` over
    /// `horizon` Ticks with `sets` aimed at `target`.
    async fn post_fork(
        &self,
        key: &str,
        horizon: u64,
        sets: &[Set],
        target: &str,
    ) -> TestResult<(StatusCode, Value)> {
        // Every set of a case starts at its own Tick.
        let interventions: Vec<Value> = sets
            .iter()
            .map(|(tick, field, value_micro)| {
                json!({
                    "ordinal": 0,
                    "effective_tick": CUT_TICK + tick,
                    "target_entity_id": target,
                    "field": field,
                    "operation": "set",
                    "value_micro": value_micro,
                })
            })
            .collect();
        let parent = factual_timeline_id(self.preview_id);
        let body = json!({
            "parent_cut": {"timeline_id": parent.inner().to_string(), "seq": 1},
            "horizon_ticks": horizon,
            "profile_id": self.mode.strict.profile_id(),
            "label": key,
            "interventions": interventions,
        });
        let app = crate::router(crate::AppState {
            gateway: self.gateway.clone(),
            ledger_view: piglor_ledger::LedgerView::default(),
            ledger_write: crate::LedgerWriteMode::Disabled,
        });
        let uri = format!("/v1/decision-previews/{}/forks", self.preview_id);
        let answer = send(&app, "POST", &uri, Some(key), Some(&body)).await?;
        drop(app);
        Ok(answer)
    }

    /// The claim of an admitted Fork of the society with `sets`.
    async fn fork(&self, key: &str, horizon: u64, sets: &[Set]) -> TestResult<Ulid> {
        let (status, answer) = self.post_fork(key, horizon, sets, SOCIETY).await?;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        let id = answer["request_id"].as_str().ok_or("no request_id")?;
        Ok(Ulid::from_string(id)?)
    }

    /// The answer of a public `GET` of `uri`.
    async fn get(&self, uri: &str) -> TestResult<Value> {
        let app = crate::router(crate::AppState {
            gateway: self.gateway.clone(),
            ledger_view: piglor_ledger::LedgerView::default(),
            ledger_write: crate::LedgerWriteMode::Disabled,
        });
        let (status, answer) = send(&app, "GET", uri, None, None).await?;
        drop(app);
        assert_eq!(status, StatusCode::OK, "{uri}: {answer}");
        Ok(answer)
    }

    /// Fork over three Ticks with [`ORDINARY`] and read it through the public
    /// routes: the Events it committed past the cut must be the published ones.
    async fn published_fork(&self) -> TestResult<Vec<Emitted>> {
        let claim = self.fork("ordinary", 3, &ORDINARY).await?;
        let result = self.complete(claim, &ORDINARY).await?;
        let fork = self.get(&format!("/v1/forks/{claim}")).await?;
        assert_eq!(fork["state"], json!("complete"), "{fork}");
        let timeline = fork["timeline_id"].as_str().ok_or("no timeline_id")?;
        let whole = self
            .get(&format!("/v1/timelines/{timeline}/events"))
            .await?;
        assert_eq!(whole["events"][0]["event_type"], json!("world.action.v1"));
        assert_eq!(whole["events"][0]["seq"], json!(1));
        let past = self
            .get(&format!("/v1/timelines/{timeline}/events?from_seq=2"))
            .await?;
        let example: Value = serde_json::from_str(FORK_EVENTS)?;
        let shown = |page: &Value| -> Vec<Value> {
            page["events"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|event| {
                    json!([
                        event["seq"],
                        event["event_type"],
                        event["payload"],
                        event["payload_hex"]
                    ])
                })
                .collect()
        };
        assert_eq!(shown(&past), shown(&example["response"]["body"]));
        self.emitted(&result).await
    }

    async fn claim(&self, claim: Ulid) -> TestResult<Arc<StoredClaimV1>> {
        let events = on_host(&self.gateway, |host| {
            scan_requests(host)
                .map(|scan| scan.events)
                .map_err(|error| format!("{error:?}"))
        })
        .await?;
        let entity = events
            .iter()
            .find(|event| event.id.inner() == claim)
            .ok_or("no claim Event")?
            .entity;
        let record = HostClassificationV1::of(&events)
            .claims
            .into_iter()
            .find(|classified| classified.claim_event_id == claim)
            .and_then(|classified| match classified.claim {
                HostClaimV1::Readable(record) => Some(*record),
                HostClaimV1::Corrupt | HostClaimV1::Replay => None,
            })
            .ok_or("no readable claim")?;
        Ok(Arc::new(StoredClaimV1 {
            claim_event_id: claim,
            entity,
            record,
        }))
    }

    /// What the members of a claim with `sets` run under, committing at most
    /// `budget` Ticks a suffix step.
    async fn setup(&self, sets: &[Set], budget: u64) -> TestResult<Arc<MemberRunSetupV1>> {
        let profile_id = self.mode.strict.profile_id().to_owned();
        let installed = self
            .gateway
            .gated_admission(profile_id)
            .await
            .ok_or("no gated admission")?;
        let mut bindings = installed.bindings;
        bindings.parent_cut_tick = CUT_TICK;
        let schemas = sets
            .iter()
            .map(|(_, field, _)| {
                SocietyArea::all()
                    .into_iter()
                    .find(|area| area.intervention_field() == *field)
                    .map(SocietyArea::intervention_schema_id)
                    .ok_or("no area declares the field")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let inputs = Inputs {
            admitted: AdmittedInputsV1 {
                bindings,
                room: room_of(&self.request),
                mode_profile_digest: [1; 32],
                profile_digest: installed.profile_digest,
                schema_ids: vec![schemas],
            },
            execution_profile: ExecutionProfileV1::from_canonical_cbor(
                self.deployment.bytes(self.mode.strict),
            )?,
            trust_policy: TrustPolicySnapshotV1::from_canonical_cbor(self.deployment.genesis())?,
        };
        Ok(Arc::new(MemberRunSetupV1 {
            registries: Box::new(Registries(Arc::clone(&self.launch))),
            inputs: Box::new(inputs),
            timelines: self.gateway.counterfactual_timelines(),
            tick_budget: NonZeroU64::new(budget).ok_or("an empty budget")?,
        }))
    }

    async fn ports(
        &self,
        claim: Ulid,
        sets: &[Set],
        budget: u64,
    ) -> TestResult<GatewayClaimRunV1<'_>> {
        let stored = self.claim(claim).await?;
        let setup = self.setup(sets, budget).await?;
        Ok(GatewayClaimRunV1::new(
            &self.gateway,
            stored,
            ParentCheckV1::Skip,
            setup,
        ))
    }

    async fn complete(&self, claim: Ulid, sets: &[Set]) -> TestResult<MemberResultV1> {
        let ran = {
            let ports = self.ports(claim, sets, 8).await?;
            run_claim(ports, claim).await
        };
        let result = ran?;
        assert_eq!(
            result.state,
            MemberStateV1::Complete,
            "{:?}",
            result.failure
        );
        Ok(result)
    }

    /// The area Events of the Fork of `result`, in Timeline order.
    async fn emitted(&self, result: &MemberResultV1) -> TestResult<Vec<Emitted>> {
        let fork = TimelineId::from_ulid(result.timeline_id.ok_or("no Fork")?);
        let events = on_host(&self.gateway, move |host| {
            host.read_fenced(|reads| {
                let bounds = EventReadBounds::new(1_024, 64, 1, usize::MAX);
                reads.read_bounded(fork, SeqRange::all(), bounds)
            })
            .map_err(|error| format!("{error:?}"))
        })
        .await?;
        let areas = SocietyArea::all().map(SocietyArea::event_type);
        Ok(events
            .into_iter()
            .filter(|event| areas.contains(&event.event_type.as_str()))
            .map(|event| {
                (
                    event.event_type.as_str().to_owned(),
                    event.entity,
                    event.payload.as_slice().to_vec(),
                )
            })
            .collect())
    }

    /// Fork, run the member and give its Events.
    async fn run(&self, key: &str, horizon: u64, sets: &[Set]) -> TestResult<Vec<Emitted>> {
        let claim = self.fork(key, horizon, sets).await?;
        let result = self.complete(claim, sets).await?;
        assert_eq!(result.committed_through_tick, Some(CUT_TICK + horizon));
        self.emitted(&result).await
    }
}

/// The area values of each Tick of `emitted`, checking that every Tick holds
/// the three areas in the Driver order, about the society, naming nobody.
fn values(emitted: &[Emitted]) -> TestResult<Vec<Tick>> {
    let society = entity(SOCIETY)?;
    let expected: Vec<(&str, EntityId)> = SocietyArea::all()
        .into_iter()
        .map(|area| (area.event_type(), society))
        .collect();
    let mut all = Vec::new();
    for tick in emitted.chunks(3) {
        let about: Vec<(&str, EntityId)> = tick
            .iter()
            .map(|(event_type, entity, _)| (event_type.as_str(), *entity))
            .collect();
        assert_eq!(about, expected);
        let mut read = [0; 3];
        for (slot, (_, _, payload)) in read.iter_mut().zip(tick) {
            let signal = decode_signal(payload)?;
            assert_eq!((signal.subject, signal.object), (None, None));
            *slot = signal.value.to_bits();
        }
        all.push(read);
    }
    Ok(all)
}

#[tokio::test]
async fn a_fork_of_one_simulated_action_commits_its_first_tick() -> TestResult {
    let town = Town::new(LOCAL_MODE).await?;
    let emitted = town.run("first", 1, &ORDINARY).await?;
    assert_eq!(values(&emitted)?, ticks([[0.25, 0.0, 0.0]]));
    town.gateway.shutdown().await?;
    drop(town);
    Ok(())
}

/// The Events of an ordinary and an adversarial Fork under `mode`.
async fn both_conditions(mode: Mode) -> TestResult<[Vec<Emitted>; 2]> {
    let town = Town::new(mode).await?;
    let ordinary = town.published_fork().await?;
    let adversarial = town.run("adversarial", 3, &ADVERSARIAL).await?;
    // An area field aimed at another participant is refused.
    let aimed = town.post_fork("aimed", 3, &ORDINARY, ACTOR).await?;
    assert_eq!(
        (aimed.0, aimed.1["code"].clone()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!("admission-rejected")
        )
    );
    town.gateway.shutdown().await?;
    drop(town);
    Ok([ordinary, adversarial])
}

#[tokio::test]
async fn ordinary_and_adversarial_forks_move_the_areas_alike_in_both_modes() -> TestResult {
    let local = Box::pin(both_conditions(LOCAL_MODE)).await?;
    let [ordinary, adversarial] = &local;
    assert_eq!(
        values(ordinary)?,
        ticks([
            [0.25, 0.0, 0.0],
            [0.25, 0.125, 0.0],
            [0.25, 0.125, 0.093_75]
        ])
    );
    assert_eq!(
        values(adversarial)?,
        ticks([
            [-0.75, 0.0, 0.0],
            [-0.75, -0.375, 0.0],
            [-0.75, -0.375, -0.281_25]
        ])
    );
    let air_gapped = Box::pin(both_conditions(AIR_GAPPED_MODE)).await?;
    assert_eq!(air_gapped, local);
    Ok(())
}

/// A Fork's name, its two sets and the values of its fourth and fifth Ticks.
type Replaced = (&'static str, [Set; 2], [[f64; 3]; 2]);

#[tokio::test]
async fn a_value_set_from_the_fourth_tick_replaces_that_areas_reaction() -> TestResult {
    let town = Town::new(LOCAL_MODE).await?;
    let before = [
        [0.25, 0.0, 0.0],
        [0.25, 0.125, 0.0],
        [0.25, 0.125, 0.093_75],
    ];
    let cases: [Replaced; 2] = [
        (
            "b",
            [(1, "signal_a", 250_000), (4, "signal_b", -750_000)],
            [[0.25, -0.75, 0.093_75], [0.25, -0.75, -0.562_5]],
        ),
        (
            "c",
            [(1, "signal_a", 250_000), (4, "signal_c", -750_000)],
            [[0.25, 0.125, -0.75], [0.25, 0.125, -0.75]],
        ),
    ];
    for (key, sets, after) in cases {
        let emitted = town.run(key, 5, &sets).await?;
        let [first, second, third] = before;
        let [fourth, fifth] = after;
        assert_eq!(
            values(&emitted)?,
            ticks([first, second, third, fourth, fifth]),
            "{key}"
        );
    }
    town.gateway.shutdown().await?;
    drop(town);
    Ok(())
}

/// Admit the claim's member and commit one Tick of its suffix.
async fn stop_mid_suffix(town: &Town, claim: Ulid) -> TestResult {
    let mut ports = town.ports(claim, &ORDINARY, 1).await?;
    let mut member = ports.member_ports(0);
    drop(ports);
    must(member.fork_step().await);
    let read = must(member.guarded_read(false).await);
    let declared = must(member.declare(&read.snapshot).await);
    must(member.publish(&declared, read.revocation_epoch).await);
    must(member.admit(&declared, read.revocation_epoch).await);
    let paused = SuffixOutcomeV1::Paused {
        committed_through_tick: 3,
    };
    assert_eq!(member.suffix_step().await, Ok(paused));
    drop(member);
    Ok(())
}

/// What outlives the Gateway of a [`Town`].
struct Stored {
    directory: tempfile::TempDir,
    deployment: Deployment,
    mode: Mode,
    request: PreviewRequestV1,
    preview_id: EventId,
}

impl Town {
    /// Shut the Gateway down and drop it.
    async fn stopped(self) -> TestResult<Stored> {
        self.gateway.shutdown().await?;
        drop(self.gateway);
        Ok(Stored {
            directory: self.directory,
            deployment: self.deployment,
            mode: self.mode,
            request: self.request,
            preview_id: self.preview_id,
        })
    }
}

impl Town {
    /// An admitted Fork of [`ORDINARY`] whose Fork Timeline exists, on a
    /// stopped Gateway.
    async fn stopped_after_fork(self) -> TestResult<(Ulid, Stored)> {
        let claim = self.fork("restart", 3, &ORDINARY).await?;
        let mut ports = self.ports(claim, &ORDINARY, 1).await?;
        let mut member = ports.member_ports(0);
        drop(ports);
        must(member.fork_step().await);
        drop(member);
        let stored = self.stopped().await?;
        Ok((claim, stored))
    }
}

impl Stored {
    /// A Gateway composed over the store, as after a restart.
    async fn served(self) -> TestResult<Town> {
        let ids = LaunchPluginIdsV1::fresh();
        let (gateway, launched) = composed(&self.directory, self.mode, &self.deployment, ids)?;
        let launch = Arc::new(launched.ok_or("the launch composition did not register")?);
        let gateway = admitting_areas(gateway, self.mode, &self.request).await?;
        Ok(Town {
            gateway,
            launch,
            directory: self.directory,
            deployment: self.deployment,
            mode: self.mode,
            request: self.request,
            preview_id: self.preview_id,
        })
    }

    /// A copy of the store.
    fn copied(&self) -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        let (from, to) = (store_path(&self.directory)?, store_path(&directory)?);
        for suffix in ["", "-wal"] {
            let file = format!("{from}{suffix}");
            if std::path::Path::new(&file).exists() {
                std::fs::copy(file, format!("{to}{suffix}"))?;
            }
        }
        Ok(Self {
            directory,
            deployment: Deployment::provisioned_with(self.mode.scope, "full-suffix-from-cut")?,
            mode: self.mode,
            request: self.request.clone(),
            preview_id: self.preview_id,
        })
    }
}

#[tokio::test]
async fn a_suffix_stopped_by_a_restart_seals_the_uninterrupted_digest() -> TestResult {
    let (claim, stored) = Town::new(LOCAL_MODE).await?.stopped_after_fork().await?;
    let straight = stored.copied()?.served().await?;
    let restarted = stored.served().await?;
    let uninterrupted = straight.complete(claim, &ORDINARY).await?;
    stop_mid_suffix(&restarted, claim).await?;
    let restarted = restarted.stopped().await?.served().await?;
    let resumed = restarted.complete(claim, &ORDINARY).await?;
    assert!(resumed.suffix_digest.is_some());
    assert_eq!(resumed.suffix_digest, uninterrupted.suffix_digest);
    assert_eq!(
        restarted.emitted(&resumed).await?,
        straight.emitted(&uninterrupted).await?
    );
    straight.gateway.shutdown().await?;
    restarted.gateway.shutdown().await?;
    drop((straight, restarted));
    Ok(())
}

/// What a registry's configuration and admitted policies amount to.
fn evidence(registry: &PluginRegistry) -> impl PartialEq + std::fmt::Debug + use<> {
    (
        registry.composition(),
        registry.plugin_ownership_rows(),
        registry.execution_profile_digests(),
    )
}

#[tokio::test]
async fn the_fork_registry_is_the_installed_composition_whoever_the_society_is() -> TestResult {
    let town = Town::new(LOCAL_MODE).await?;
    let claim = town.fork("registry", 1, &ORDINARY).await?;
    let stored = town.claim(claim).await?;
    let participant = |kind| RoomParticipantV1 {
        entity_id: EntityId::new(),
        kind,
    };
    let room = [participant(RoomParticipantKindV1::Society)];
    let fork = town
        .launch
        .fork_registry(stored.claim_ref(), &room)
        .ok_or("no Fork registry")?;
    assert_eq!(fork.installed, town.gateway.action_registry.composition());
    assert_eq!(
        evidence(&fork.registry),
        evidence(&town.gateway.action_registry)
    );
    let drivers: Vec<String> = fork
        .registry
        .plugin_names()
        .skip(1)
        .map(|name| format!("{name}-driver"))
        .collect();
    assert_eq!(drivers, SOCIETY_AREA_DRIVER_ORDER_V1);
    town.gateway.shutdown().await?;
    drop(town);
    Ok(())
}
