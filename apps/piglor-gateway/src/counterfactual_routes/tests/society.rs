//! The society areas on the release launch composition: Forks of a factual
//! Timeline that holds one simulated action and no Tick, over the public routes
//! and the test profile seam, with each member run to its result.

use std::num::NonZeroU64;

use pos_core::{
    EntityId, ErasureRecoveryLimitsV1, ErasureReferenceV1, EventId, EventReadBounds, SeqRange,
};
use pos_plugin_society::{decode_signal, SocietyArea, SOCIETY_AREA_DRIVER_ORDER_V1};
use pos_runtime::{ErasureCoordinatorAuthorityV1, ErasureCoordinatorCompositionV1, PluginRegistry};

use super::*;
use crate::{
    decision_preview::tests::{provision, served_in},
    executor::{
        counterfactual::{
            claim_ports::{store::tests::stored_claim_of, GatewayClaimRunV1, StoredClaimV1},
            claim_records::ParentCheckV1,
            claim_run::{
                ClaimDispatcherV1, ClaimOutcomeV1, ClaimRunPortsV1, ClaimStorePortsV1, HostWorkV1,
                ReplayHandlerV1,
            },
            commit::sources::tests::must,
            member_run::{BackoffV1, MemberPortsV1, SuffixOutcomeV1},
            records::{MemberResultV1, MemberStateV1},
        },
        decision_preview::tests::{actor, entity, ACTOR, SOCIETY},
    },
    installed_profiles::tests::{AIR_GAPPED, VERIFIED_CLOSURE},
    launch_composition::tests::{move_of, provision_body, BODY},
    local_fork_service::tests::ForkTestAuthority,
    local_principal::{local_gateway_over, owner_seed::memory_gateway_grants, provision_on_host},
    mode_profile::{bind_test_store, test_attach_host, test_binding, GatewayModeProfileIdV1},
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

mod worker;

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
async fn run_claim(ports: GatewayClaimRunV1<'_>, claim: Ulid) -> TestResult<MemberResultV1> {
    let results = run_members(ports, claim, 1).await?;
    Ok(results.into_iter().next().ok_or("no member result")?)
}

/// Run the claim's `members` to its marker and give their results.
async fn run_members(
    mut ports: GatewayClaimRunV1<'_>,
    claim: Ulid,
    members: u8,
) -> TestResult<Vec<MemberResultV1>> {
    let work = HostWorkV1::Counterfactual {
        claim_event_id: claim,
        members,
    };
    let outcome = ClaimDispatcherV1::<NoReplay>::new(None)
        .run(work, &mut ports, &mut NoPause)
        .await;
    assert_eq!(outcome, ClaimOutcomeV1::Marked);
    Ok(must(ports.written_results().await))
}

/// An erasure authority that admits Forks, which the closed composition
/// refuses.
fn admitting_forks() -> TestResult<ErasureCoordinatorCompositionV1> {
    let authority: Arc<dyn ErasureCoordinatorAuthorityV1> = Arc::new(ForkTestAuthority::default());
    let coordinator = ErasureReferenceV1::from_digest([30; 32]);
    Ok(ErasureCoordinatorCompositionV1::new(
        authority,
        coordinator,
    )?)
}

/// `host` as a serve start takes it, attached to the mode's binding.
fn attached(mut host: ErasureExecutionHostV1, mode: Mode) -> TestResult<ErasureExecutionHostV1> {
    // The stored revisions are person rows, which a host opens only with a
    // key file.
    host.assign_test_person_key(actor()?)?;
    Ok(test_attach_host(host, &test_binding(mode.id, [])))
}

/// The host of the store at `directory`, under [`admitting_forks`].
fn reopened(directory: &tempfile::TempDir, mode: Mode) -> TestResult<ErasureExecutionHostV1> {
    let host = open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: store_path(directory)?,
        },
        GatewayHostStoreV1::Standard,
        &admitting_forks()?,
    )?;
    attached(host, mode)
}

/// A served Gateway with the release launch composition over one store.
struct Town {
    directory: tempfile::TempDir,
    deployment: Arc<Deployment>,
    mode: Mode,
    gateway: Gateway,
    preview_id: EventId,
    /// The Tick of the factual cut, from which a Fork's Ticks are counted.
    cut_tick: u64,
}

/// The release composition of the store at `directory`.
fn composed(
    directory: &tempfile::TempDir,
    mode: Mode,
    deployment: &Deployment,
) -> TestResult<Gateway> {
    let allowed = PositiveRegistrationV1::Allowed;
    composed_with(directory, mode, deployment, (allowed, |gateway| gateway))
}

/// [`composed`] under `registration`, with `wrap` applied to the installed
/// profiles before the launch composition takes them.
fn composed_with(
    directory: &tempfile::TempDir,
    mode: Mode,
    deployment: &Deployment,
    launch: (PositiveRegistrationV1, impl FnOnce(Gateway) -> Gateway),
) -> TestResult<Gateway> {
    composed_over(reopened(directory, mode)?, mode, deployment, launch)
}

/// [`composed_with`] over `host`.
fn composed_over(
    host: ErasureExecutionHostV1,
    mode: Mode,
    deployment: &Deployment,
    (registration, wrap): (PositiveRegistrationV1, impl FnOnce(Gateway) -> Gateway),
) -> TestResult<Gateway> {
    let binding = test_binding(mode.id, []);
    let tuples = deployment.tuples(&Row::ALL);
    let install = |gateway: Gateway| {
        let closure = Some(VERIFIED_CLOSURE);
        wrap(gateway.with_table_profiles(&tuples, &deployment.path(), mode.scope, closure))
    };
    let mut gateway = local_gateway_over(host, None, &binding, (registration, install))?;
    gateway.store.lift_deadlines_for_test();
    Ok(gateway.with_composed_for_test())
}

/// The Interventions of `sets` after a cut at `cut_tick`, each aimed at
/// `target`.
fn interventions(cut_tick: u64, sets: &[Set], target: &str) -> Vec<Value> {
    // Every set of a case starts at its own Tick.
    sets.iter()
        .map(|(tick, field, value_micro)| {
            json!({
                "ordinal": 0,
                "effective_tick": cut_tick + tick,
                "target_entity_id": target,
                "field": field,
                "operation": "set",
                "value_micro": value_micro,
            })
        })
        .collect()
}

/// The consent under which the society Forks are made.
fn fork_grant() -> LocalConsentGrantDraftV1 {
    LocalConsentGrantDraftV1 {
        purpose: "operation".to_owned(),
        data_categories: vec!["fork".to_owned(), "ensemble".to_owned()],
        export_permitted: true,
        fork_permitted: true,
    }
}

/// The deployment of `mode`, under `full-suffix-from-cut`.
fn deployed(mode: Mode) -> TestResult<Arc<Deployment>> {
    let deployment = Deployment::provisioned_with(mode.scope, "full-suffix-from-cut")?;
    Ok(Arc::new(deployment))
}

/// Install the live profile of `mode` in the host table.
fn install_live(mode: Mode, deployment: &Deployment) {
    pos_runtime::install_test_host_execution_profile_v1(
        mode.live.profile_id(),
        mode.scope,
        deployment.bytes(mode.live).to_vec(),
    );
}

/// The preview request of `served` under the strict profile of `mode`.
async fn strict_request(served: &Served, mode: Mode) -> TestResult<PreviewRequestV1> {
    Ok(PreviewRequestV1 {
        profile_id: mode.strict.profile_id().to_owned(),
        ..seed(served).await?
    })
}

/// The consent the Principal of `gateway` discloses, over its routes.
async fn disclosed(gateway: Gateway) -> TestResult<Served> {
    let app = crate::router(crate::AppState {
        gateway: gateway.clone(),
        ledger_view: piglor_ledger::LedgerView::default(),
        ledger_write: crate::LedgerWriteMode::Disabled,
    });
    let (_, session) = send(&app, "GET", "/v1/session", None, None).await?;
    let consent = session["consents"][0]["consent_ref"]
        .as_str()
        .ok_or("no consent_ref")?;
    Ok(Served {
        consent: EntityId::from_ulid(Ulid::from_string(consent)?),
        gateway,
        app,
    })
}

impl Town {
    /// A store whose factual Timeline holds one simulated action and no Tick,
    /// served under `full-suffix-from-cut`.
    async fn new(mode: Mode) -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        let deployment = deployed(mode)?;
        let catalogue = (
            &ReleaseActionCatalogueV1 { registers: false }
                as &dyn crate::simulated_action::InstalledActionCatalogueV1,
            &[] as &[EntityId],
        );
        let grant = fork_grant();
        let served = served_in(mode.id, &directory, &OPERATIONS, catalogue, None, grant).await?;
        let request = strict_request(&served, mode).await?;
        served.gateway.shutdown().await?;
        drop(served);
        provision_body(&mut reopened(&directory, mode)?)?;
        install_live(mode, &deployment);
        let gateway = composed(&directory, mode, &deployment)?;
        let town = Self::previewed(directory, deployment, mode, gateway, request).await?;
        let action = SimulatedActionRequestV1 {
            preview_id: town.preview_id,
            idempotency_key: "action".to_owned(),
            proposal: move_of(actor()?, BODY, 1)?,
            observed_seq: 0,
        };
        town.gateway
            .submit_simulated_action(action)
            .await
            .map_err(failed)?;
        Ok(town)
    }

    /// [`Self::new`] over a Memory store, which lives only as long as its one
    /// Gateway, so `directory` holds no store.
    ///
    /// The factual action is written directly. A Memory store stays bound to
    /// the authority writer of the host that provisioned its Principal, so
    /// the served Gateway can't admit an action there. An Event written this
    /// way is no Tick, so the cut is at Tick 0.
    async fn in_memory(mode: Mode) -> TestResult<Self> {
        let directory = tempfile::tempdir()?;
        let deployment = deployed(mode)?;
        let provisioned = provision(&OPERATIONS, vec![fork_grant()])?;
        let mut store = MemoryStore::new().with_unbound_open_gate_for_test();
        bind_test_store(&mut store, mode.id)?;
        let store =
            memory_gateway_grants(store, &provisioned).map_err(|error| error.to_string())?;
        let mut host = ErasureExecutionHostV1::recover_memory_fixture_with_authority(
            store,
            &admitting_forks()?,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        )?;
        provision_on_host(&mut host, &provisioned)?;
        let mut host = attached(host, mode)?;
        provision_body(&mut host)?;
        install_live(mode, &deployment);
        let allowed = PositiveRegistrationV1::Allowed;
        let gateway = composed_over(host, mode, &deployment, (allowed, |gateway| gateway))?;
        let served = disclosed(gateway).await?;
        let request = strict_request(&served, mode).await?;
        let gateway = served.gateway.clone();
        drop(served);
        let mut town = Self::previewed(directory, deployment, mode, gateway, request).await?;
        town.record_action().await?;
        town.cut_tick = 0;
        Ok(town)
    }

    /// Write the Event of one move of the actor to the factual Timeline.
    async fn record_action(&self) -> TestResult {
        let actor = actor()?;
        let timeline = factual_timeline_id(self.preview_id);
        let draft = {
            let proposal = move_of(actor, BODY, 1)?;
            EventDraft::new(actor, proposal.event_type, proposal.payload)
        };
        on_host(&self.gateway, move |host| {
            host.command_sender()
                .and_then(|mut commands| {
                    commands.create_owned_root_with_id(timeline, "factual", actor)?;
                    commands.append(timeline, &[draft])
                })
                .map(drop)
                .map_err(|error| format!("{error:?}"))
        })
        .await
    }

    /// The town of `gateway`, once it previewed `request`.
    async fn previewed(
        directory: tempfile::TempDir,
        deployment: Arc<Deployment>,
        mode: Mode,
        gateway: Gateway,
        request: PreviewRequestV1,
    ) -> TestResult<Self> {
        assert!(gateway.registration_active());
        let permit = preview_permit(&gateway).await?;
        let preview_id = gateway
            .create_decision_preview(permit, "preview", request)
            .await
            .map_err(failed)?
            .preview_id;
        Ok(Self {
            directory,
            deployment,
            mode,
            gateway,
            preview_id,
            cut_tick: CUT_TICK,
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
        let parent = factual_timeline_id(self.preview_id);
        let body = json!({
            "parent_cut": {"timeline_id": parent.inner().to_string(), "seq": 1},
            "horizon_ticks": horizon,
            "profile_id": self.mode.strict.profile_id(),
            "label": key,
            "interventions": interventions(self.cut_tick, sets, target),
        });
        self.post("forks", key, &body).await
    }

    /// The answer of `POST /v1/decision-previews/{preview_id}/{route}`.
    async fn post(&self, route: &str, key: &str, body: &Value) -> TestResult<(StatusCode, Value)> {
        let app = crate::router(crate::AppState {
            gateway: self.gateway.clone(),
            ledger_view: piglor_ledger::LedgerView::default(),
            ledger_write: crate::LedgerWriteMode::Disabled,
        });
        let uri = format!("/v1/decision-previews/{}/{route}", self.preview_id);
        let answer = send(&app, "POST", &uri, Some(key), Some(body)).await?;
        drop(app);
        Ok(answer)
    }

    /// The claim of an admitted ensemble of an ordinary and an adversarial
    /// Fork of the society over three Ticks.
    async fn ensemble(&self) -> TestResult<Ulid> {
        let condition = |condition: &str, sets: &[Set]| {
            json!({
                "label": condition,
                "condition": condition,
                "interventions": interventions(self.cut_tick, sets, SOCIETY),
            })
        };
        let parent = factual_timeline_id(self.preview_id);
        let body = json!({
            "parent_cut": {"timeline_id": parent.inner().to_string(), "seq": 1},
            "horizon_ticks": 3,
            "profile_id": self.mode.strict.profile_id(),
            "conditions": [
                condition("ordinary", &ORDINARY),
                condition("adversarial", &ADVERSARIAL),
            ],
            "measures": [],
        });
        let (status, answer) = self.post("ensembles", "ensemble", &body).await?;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        let id = answer["request_id"].as_str().ok_or("no request_id")?;
        Ok(Ulid::from_string(id)?)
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
        let result = self.complete(claim).await?;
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
        // Every member but the Event IDs, which each run makes anew.
        let shown = |page: &Value| -> Value {
            let mut page = page.clone();
            for event in page["events"].as_array_mut().into_iter().flatten() {
                if let Some(members) = event.as_object_mut() {
                    members.remove("id");
                }
            }
            page
        };
        assert_eq!(shown(&past), shown(&example["response"]["body"]));
        self.emitted(&result).await
    }

    async fn claim(&self, claim: Ulid) -> TestResult<Arc<StoredClaimV1>> {
        let stored = on_host(&self.gateway, move |host| Ok(stored_claim_of(host, claim))).await?;
        Ok(Arc::new(stored))
    }

    /// The release ports of a claim, committing at most `budget` Ticks a
    /// suffix step.
    async fn ports(&self, claim: Ulid, budget: u64) -> TestResult<GatewayClaimRunV1<'_>> {
        let stored = self.claim(claim).await?;
        let budget = NonZeroU64::new(budget).ok_or("an empty budget")?;
        let setup = Arc::new(self.gateway.counterfactual.member_setup(budget));
        Ok(GatewayClaimRunV1::new(
            &self.gateway,
            stored,
            ParentCheckV1::Skip,
            setup,
        ))
    }

    async fn complete(&self, claim: Ulid) -> TestResult<MemberResultV1> {
        let ran = {
            let ports = self.ports(claim, 8).await?;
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
        self.emitted_on(result.timeline_id.ok_or("no Fork")?).await
    }

    /// The area Events of the Fork Timeline `fork`, in Timeline order.
    async fn emitted_on(&self, fork: Ulid) -> TestResult<Vec<Emitted>> {
        let fork = TimelineId::from_ulid(fork);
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
        let result = self.complete(claim).await?;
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
    let mut ports = town.ports(claim, 1).await?;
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
    deployment: Arc<Deployment>,
    mode: Mode,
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
            preview_id: self.preview_id,
        })
    }
}

impl Town {
    /// An admitted Fork of [`ORDINARY`] whose Fork Timeline exists, on a
    /// stopped Gateway.
    async fn stopped_after_fork(self) -> TestResult<(Ulid, Stored)> {
        let claim = self.fork("restart", 3, &ORDINARY).await?;
        let mut ports = self.ports(claim, 1).await?;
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
    fn served(self) -> TestResult<Town> {
        let allowed = PositiveRegistrationV1::Allowed;
        self.served_with((allowed, |gateway| gateway))
    }

    /// [`Self::served`], composed as [`composed_with`] composes.
    fn served_with(
        self,
        composition: (PositiveRegistrationV1, impl FnOnce(Gateway) -> Gateway),
    ) -> TestResult<Town> {
        Ok(Town {
            gateway: composed_with(&self.directory, self.mode, &self.deployment, composition)?,
            directory: self.directory,
            deployment: self.deployment,
            mode: self.mode,
            preview_id: self.preview_id,
            cut_tick: CUT_TICK,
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
            deployment: Arc::new(Deployment::provisioned_with(
                self.mode.scope,
                "full-suffix-from-cut",
            )?),
            mode: self.mode,
            preview_id: self.preview_id,
        })
    }
}

#[tokio::test]
async fn a_suffix_stopped_by_a_restart_seals_the_uninterrupted_digest() -> TestResult {
    let (claim, stored) = Town::new(LOCAL_MODE).await?.stopped_after_fork().await?;
    let straight = stored.copied()?.served()?;
    let restarted = stored.served()?;
    let uninterrupted = straight.complete(claim).await?;
    stop_mid_suffix(&restarted, claim).await?;
    let restarted = restarted.stopped().await?.served()?;
    let resumed = restarted.complete(claim).await?;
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
        .gateway
        .counterfactual
        .member_setup(NonZeroU64::MIN)
        .registries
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
