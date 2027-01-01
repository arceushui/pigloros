//! A Local or Air-Gapped Gateway with one preview of a society room, an
//! ensemble of two Forks of it and their run.

use std::{
    num::NonZeroU64,
    sync::{Arc, PoisonError},
};

use axum::{http::StatusCode, Router};
use piglor_ledger::LedgerView;
use pos_conformance::counterfactual::plan::{PlanExecutionProfileRefV1, PlanTrustPolicyRefV1};
use pos_conformance::{
    draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1, ExecutionProfileV1,
    TrustPolicySnapshotV1, UnknownEdgePolicyV1,
};
use pos_core::{
    factual_classification_bundle_digest, EntityId, ErasureContainmentGateV1,
    ErasureRecoveryLimitsV1, EventId, PrincipalRefV1, TimelineId,
};
use pos_experiment::society_scenario::SocietyScenarioV1;
use pos_plugin_society::{SocietyArea, AREA_A_INTERVENTION_FIELD};
use pos_runtime::counterfactual::request_plan::PlanBindingsV1;
use pos_runtime::{
    ErasureCoordinatorCompositionV1, ErasureExecutionHostV1, PluginRegistry, PreviewRequestV1,
    RoomParticipantKindV1, RoomParticipantV1, RoomPluginRefV1, ScenarioRoomInputV1,
};
use pos_store::{memory::MemoryStore, sqlite::SqliteStore, StoreConfig};
use pos_time::counterfactual::dependency_graph::DependencyGraphBoundsV1;
use serde_json::{json, Value};
use ulid::Ulid;

use crate::{
    counterfactual_routes::tests::Installed,
    decision_preview::{
        tests::{permit, send, store_path, OTHER_ACTOR},
        GatePlanValuesV1, InstalledEpf1V1, InstalledProfilesV1,
    },
    executor::{
        counterfactual::{
            admission::{
                tests::{installed_for, record_factual},
                InstalledAdmissionV1,
            },
            claim_ports::{
                member::{
                    ForkRegistryPortV1, ForkRegistryV1, GatewayMemberPortsV1, MemberInputsPortV1,
                    MemberInputsV1, MemberRunSetupV1,
                },
                GatewayClaimRunV1, StoredClaimV1,
            },
            claim_records::{ClaimRefV1, ParentCheckV1},
            claim_run::{
                ClaimDispatcherV1, ClaimInputV1, ClaimOutcomeV1, ClaimRunPortsV1,
                ClaimStorePortsV1, HeldMemberV1, HostWorkV1, ReplayHandlerV1, ResultStepV1,
                WriteRefusalV1,
            },
            commit::{sources::tests::must, CommitRequestV1},
            host::scan_requests,
            member_fork::tests::{fork_composition, fork_host},
            member_run::BackoffV1,
            member_steps::MemberHostInputsV1,
            read_models::{locate_claim, CounterfactualReadQueryV1},
            records::{
                ConditionV1, CounterfactualKindV1, EnsembleForkRequestV1, EnsembleRequestV1,
                FailureV1, InterventionRequestV1, MeasureRequestV1, MemberResultV1, MemberStateV1,
                ParentCutV1, RoomRevisionRefV1, TerminalMarkerV1,
            },
            run::FailureCodeV1,
            timelines::CounterfactualTimelinesV1,
            worker::{failure_code_text, ConsentStopV1},
        },
        decision_preview::tests::{actor, committed_room, entity, seeded, PRINCIPAL},
    },
    installed_profiles::ProfilePlanValuesV1,
    local_principal::{
        local_gateway_with_catalogue,
        owner_seed::{memory_gateway_grants, seed_gateway_grants},
        provision_on_host, LocalConsentDraftV1, LocalConsentGrantDraftV1,
        LocalPrincipalProvisionV1,
    },
    mode_profile::{bind_test_store, test_attach_host, test_binding, GatewayModeProfileIdV1},
    projection::tests::observation,
    router,
    simulated_action::{
        factual_timeline_id, test_seam::SeamActionCatalogueV1, InstalledActionCatalogueV1,
    },
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    AppState, Gateway, GatewayOperationV1, LedgerWriteMode,
};

pub(super) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The Ticks each Fork runs unless a lab names another horizon.
const HORIZON: u16 = 20;

/// Every operation a lab may grant.
pub(super) const OPERATIONS: [GatewayOperationV1; 11] = [
    GatewayOperationV1::CREATE_DECISION_PREVIEW,
    GatewayOperationV1::READ_DECISION_PREVIEW,
    GatewayOperationV1::READ_SESSION,
    GatewayOperationV1::REVOKE_CONSENT,
    GatewayOperationV1::CREATE_FORK,
    GatewayOperationV1::READ_FORK,
    GatewayOperationV1::CREATE_ENSEMBLE,
    GatewayOperationV1::READ_ENSEMBLE,
    GatewayOperationV1::APPEND_SIGNAL,
    GatewayOperationV1::READ_EVENTS,
    GatewayOperationV1::READ_PREVIEW_EVIDENCE,
];

/// [`OPERATIONS`] without `absent`.
pub(super) fn without(absent: GatewayOperationV1) -> Vec<GatewayOperationV1> {
    OPERATIONS
        .into_iter()
        .filter(|operation| *operation != absent)
        .collect()
}

/// What one lab is built with.
pub(super) struct PlanV1 {
    pub(super) mode: GatewayModeProfileIdV1,
    pub(super) operations: Vec<GatewayOperationV1>,
    /// How many of the two Forks get host inputs; `None` runs neither.
    pub(super) run: Option<u8>,
    /// The Ticks each Fork runs.
    pub(super) horizon: u16,
    /// How many values the first Fork assigns to area A at Tick 1.
    pub(super) assignments: u16,
    /// Whether making Forks and making ensembles have a consent each.
    pub(super) split_consent: bool,
    /// The member whose result says it stopped after its generation committed.
    pub(super) cut_short: Option<u8>,
    /// Whether the store is in memory rather than a `SQLite` file.
    pub(super) memory: bool,
    /// Whether the parent observes the society's body and the ensemble
    /// measures it.
    pub(super) measured: bool,
}

impl Default for PlanV1 {
    fn default() -> Self {
        Self {
            mode: GatewayModeProfileIdV1::Local,
            operations: OPERATIONS.to_vec(),
            run: Some(2),
            horizon: HORIZON,
            assignments: 1,
            split_consent: false,
            cut_short: None,
            memory: false,
            measured: false,
        }
    }
}

pub(super) fn profile_of(mode: GatewayModeProfileIdV1) -> &'static str {
    match mode {
        GatewayModeProfileIdV1::Local => "deterministic-local-v1",
        GatewayModeProfileIdV1::AirGapped => "deterministic-air-gapped-v1",
    }
}

/// The installed-profile port that answers one read for its profile.
pub(super) struct Profiles(pub(super) InstalledEpf1V1);

impl InstalledProfilesV1 for Profiles {
    fn installed_epf1(&self, profile_id: &str) -> Option<InstalledEpf1V1> {
        Some(self.0.clone()).filter(|(id, ..)| id == profile_id)
    }
}

/// The read that admits `profile`: the raw digest `1`, a passed live row, the
/// Draft trust policy and the plan `values`.
fn admitting(profile: &str, values: GatePlanValuesV1) -> InstalledEpf1V1 {
    (profile.to_owned(), [1; 32], true, trust_policy(), values)
}

/// The read that admits the EPF1 whose plan values `installed` binds.
pub(super) fn trusted_read(installed: &InstalledAdmissionV1) -> InstalledEpf1V1 {
    let bindings = installed.bindings.clone();
    let profile = bindings.execution_profile.profile_id.clone();
    let values = ProfilePlanValuesV1 {
        execution_profile: bindings.execution_profile,
        classification_bundle_digest: bindings.classification_bundle_digest,
        unknown_edge_policy: bindings.unknown_edge_policy,
        scheduler_digest: bindings.scheduler_digest,
        numeric_profile_digest: bindings.numeric_profile_digest,
        budget_digest: bindings.budget_digest,
        failure_policy_digest: bindings.failure_policy_digest,
        evaluator_identity_digest: [0xa2; 32],
        record: Arc::new(execution_profile("deterministic-local-v1")),
    };
    admitting(&profile, Some(values))
}

/// The three area Plugins and Drivers, which emit onto `society`.
pub(super) fn society_registry(society: EntityId) -> PluginRegistry {
    let gate = Arc::new(ErasureContainmentGateV1::new_test_open());
    must(SocietyScenarioV1::new(society).registry(gate))
}

struct SocietyRegistries(EntityId);

impl ForkRegistryPortV1 for SocietyRegistries {
    fn fork_registry(&self, _: ClaimRefV1<'_>, _: &[RoomParticipantV1]) -> Option<ForkRegistryV1> {
        let registry = society_registry(self.0);
        Some(ForkRegistryV1 {
            installed: registry.composition(),
            registry,
        })
    }
}

fn execution_profile(profile: &str) -> ExecutionProfileV1 {
    let bytes = must(draft_execution_profile_bytes_v1(profile));
    must(ExecutionProfileV1::from_canonical_cbor(&bytes))
}

fn trust_policy() -> TrustPolicySnapshotV1 {
    let bytes = must(draft_trust_policy_snapshot_bytes_v1());
    must(TrustPolicySnapshotV1::from_canonical_cbor(&bytes))
}

/// The host inputs of the first `members` members.
struct SocietyInputs {
    installed: InstalledAdmissionV1,
    profile: &'static str,
    members: u8,
    bounds: DependencyGraphBoundsV1,
}

/// The graph bounds of a lab's run, far above what its Forks record.
const BOUNDS: DependencyGraphBoundsV1 = DependencyGraphBoundsV1 {
    max_nodes: 5_000,
    max_edges: 5_000,
};

impl MemberInputsPortV1 for SocietyInputs {
    fn member_inputs(&self, claim: ClaimRefV1<'_>, member: u8) -> Option<MemberInputsV1> {
        (member < self.members).then(|| MemberInputsV1 {
            admission: InstalledAdmissionV1 {
                bindings: PlanBindingsV1 {
                    parent_cut_tick: 0,
                    ..self.installed.bindings.clone()
                },
                profile_digest: claim.record.profile_digest,
                ..self.installed.clone()
            },
            host: MemberHostInputsV1 {
                execution_profile: execution_profile(self.profile),
                trust_policy: trust_policy(),
                bounds: self.bounds,
                evaluator_identity_digest: [0xa2; 32],
            },
        })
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

/// Run `operation` on the Gateway's host as one store command.
pub(super) async fn on_host<T: Send + 'static>(
    gateway: &Gateway,
    operation: impl FnOnce(&mut ErasureExecutionHostV1) -> Result<T, String> + Send + 'static,
) -> TestResult<T> {
    crate::decision_preview::tests::on_host(gateway, operation).await
}

pub(super) fn app_of(gateway: Gateway) -> Router {
    router(AppState {
        gateway,
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    })
}

/// The provisioning of the actor, with one consent for Forks and ensembles,
/// or with `split` one for each.
fn provision(
    operations: &[GatewayOperationV1],
    split: bool,
) -> TestResult<LocalPrincipalProvisionV1> {
    let actor = actor()?;
    let grant = |categories: &[&str]| LocalConsentGrantDraftV1 {
        purpose: "operation".to_owned(),
        data_categories: categories
            .iter()
            .map(|&category| category.to_owned())
            .collect(),
        export_permitted: true,
        fork_permitted: true,
    };
    let grants = if split {
        vec![grant(&["fork"]), grant(&["ensemble"])]
    } else {
        vec![grant(&["fork", "ensemble"])]
    };
    Ok(LocalPrincipalProvisionV1::try_new_provisioned(
        &PrincipalRefV1::try_new(PRINCIPAL, "local")?,
        [actor, entity(OTHER_ACTOR)?],
        operations.iter().copied(),
        Some(&LocalConsentDraftV1 {
            subject: actor,
            grantee: actor,
            grants,
        }),
        None,
    )?)
}

/// A Gateway that may run Forks over a new store at `directory`, provisioned
/// and bound to `mode`.
fn forking_gateway(
    directory: &tempfile::TempDir,
    mode: GatewayModeProfileIdV1,
    operations: &[GatewayOperationV1],
    split_consent: bool,
) -> TestResult<Gateway> {
    let path = store_path(directory)?;
    bind_test_store(&mut SqliteStore::open(&path)?, mode)?;
    let provisioned = provision(operations, split_consent)?;
    let host = || {
        open_recovered_erasure_host(
            StoreConfig::Sqlite { path: path.clone() },
            GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        )
    };
    provision_on_host(&mut host()?, &provisioned)?;
    seed_gateway_grants(&path, &provisioned)?;
    provision_on_host(&mut host()?, &provisioned)?;
    open_gateway(path, mode)
}

/// [`forking_gateway`] over a new in-memory store.
fn memory_forking_gateway(
    mode: GatewayModeProfileIdV1,
    operations: &[GatewayOperationV1],
    split_consent: bool,
) -> TestResult<Gateway> {
    let mut store = MemoryStore::new().with_unbound_open_gate_for_test();
    bind_test_store(&mut store, mode)?;
    let provisioned = provision(operations, split_consent)?;
    let store = memory_gateway_grants(store, &provisioned).map_err(|error| error.to_string())?;
    let mut host = ErasureExecutionHostV1::recover_memory_fixture_with_authority(
        store,
        &fork_composition(),
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    provision_on_host(&mut host, &provisioned)?;
    gateway_on(host, mode)
}

/// A Gateway that may run Forks over the provisioned store at `path`.
fn open_gateway(path: String, mode: GatewayModeProfileIdV1) -> TestResult<Gateway> {
    gateway_on(fork_host(StoreConfig::Sqlite { path }), mode)
}

/// A Gateway over the provisioned store `forking` owns.
fn gateway_on(
    forking: ErasureExecutionHostV1,
    mode: GatewayModeProfileIdV1,
) -> TestResult<Gateway> {
    let binding = test_binding(mode, []);
    let catalogue: (&dyn InstalledActionCatalogueV1, &[EntityId]) = (&SeamActionCatalogueV1, &[]);
    let mut host = test_attach_host(forking, &binding);
    // The revisions are person rows, which a host opens only with a key file.
    host.assign_test_person_key(actor()?)?;
    Ok(local_gateway_with_catalogue(
        host, None, &binding, catalogue,
    )?)
}

/// The input of a room of the actor and `societies` that runs the three
/// areas, under the consent `consent`.
pub(super) fn room_input(
    societies: &[EntityId],
    consent: EntityId,
) -> Result<ScenarioRoomInputV1, String> {
    let participant = |entity_id, kind| RoomParticipantV1 { entity_id, kind };
    let mut participants = vec![participant(actor()?, RoomParticipantKindV1::Persona)];
    participants.extend(
        societies
            .iter()
            .map(|&society| participant(society, RoomParticipantKindV1::Society)),
    );
    Ok(ScenarioRoomInputV1 {
        schema_version: 1,
        tick_duration_ms: 100,
        max_ticks: 600,
        scheduler_seed: [4; 32],
        scheduler_policy: 0,
        intervention_policy: 1,
        plugins: SocietyArea::all()
            .map(|area| RoomPluginRefV1 {
                plugin_id: area.plugin_name().to_owned(),
                version: "0.1.0".to_owned(),
            })
            .to_vec(),
        rules: Vec::new(),
        participants,
        initial_conditions: Vec::new(),
        governance_ref: EntityId::new(),
        privacy_export_ref: consent,
        resident_key_backup: None,
        model_residents: pos_runtime::RoomResidentsV1::default(),
    })
}

/// A room of the actor and `society` that runs the three areas.
fn society_room(
    host: &mut ErasureExecutionHostV1,
    society: EntityId,
    consent: EntityId,
    horizon: u16,
) -> Result<pos_runtime::PreviewRevisionRefV1, String> {
    let mut input = room_input(&[society], consent)?;
    // A Fork runs no further than its room's Ticks.
    input.max_ticks = input.max_ticks.max(u32::from(horizon));
    let catalogue = society_registry(society).scenario_room_catalogue_v1();
    committed_room(host, input, catalogue)
}

/// An installed composition of the three areas for the room `room`.
fn installed_admission(
    host: &mut ErasureExecutionHostV1,
    room: &RoomRevisionRefV1,
    profile: &str,
) -> InstalledAdmissionV1 {
    let mut installed = installed_for(host, room);
    let bindings = &mut installed.bindings;
    bindings.execution_profile = must(PlanExecutionProfileRefV1::from_execution_profile_v1(
        &execution_profile(profile),
    ));
    bindings.trust_policy = must(PlanTrustPolicyRefV1::from_trust_policy_snapshot_v1(
        &trust_policy(),
    ));
    bindings.classification_bundle_digest = *factual_classification_bundle_digest().as_bytes();
    // The factual Timeline records no pass of the areas, so each Fork's first
    // step nodes have no input, which only this policy admits.
    bindings.unknown_edge_policy = UnknownEdgePolicyV1::FullSuffixFromCut;
    installed.targets = SocietyArea::all()
        .map(|area| {
            let field = area.intervention_field().to_owned();
            (area.intervention_schema_id(), field)
        })
        .to_vec();
    installed
}

/// The factual Timeline of [`record_factual`], whose two Events observe
/// `body`.
fn record_observed(host: &mut ErasureExecutionHostV1, preview: Ulid, body: EntityId) -> TimelineId {
    let actor = must(actor());
    let timeline = factual_timeline_id(EventId::from_ulid(preview));
    let drafts = [observation(body, 1), observation(body, 2)];
    let mut commands = must(host.command_sender());
    must(commands.create_owned_root_with_id(timeline, "decision-preview-factual", actor));
    must(commands.append(timeline, &drafts));
    timeline
}

/// Have the ensemble `request` measure where `body` is.
pub(super) fn measure_body(request: &mut CommitRequestV1, body: EntityId) {
    if let CommitRequestV1::Ensemble(ensemble) = request {
        ensemble.measures = vec![MeasureRequestV1 {
            state_schema_id: "world.body.v1".to_owned(),
            entity_id: body.inner(),
            field: "pos_x".to_owned(),
        }];
    }
}

/// An ensemble of two Forks that assign area A another value at Tick 1, the
/// first of them `assignments` times.
pub(super) fn ensemble_request(
    preview_id: Ulid,
    parent: TimelineId,
    society: EntityId,
    profile: &str,
    (horizon_ticks, assignments): (u16, u16),
) -> CommitRequestV1 {
    let forks = [
        (ConditionV1::Ordinary, 500_000, assignments),
        (ConditionV1::Adversarial, -500_000, 1),
    ]
    .map(|(condition, value_micro, count)| EnsembleForkRequestV1 {
        label: "member".to_owned(),
        condition,
        interventions: (0..count)
            .map(|ordinal| InterventionRequestV1 {
                effective_tick: 1,
                ordinal,
                target_entity_id: society.inner(),
                field: AREA_A_INTERVENTION_FIELD.to_owned(),
                value_micro,
                rationale: Some("what if".to_owned()),
            })
            .collect(),
    })
    .to_vec();
    CommitRequestV1::Ensemble(EnsembleRequestV1 {
        preview_id,
        parent_cut: ParentCutV1 {
            timeline_id: parent.inner(),
            seq: 2,
        },
        horizon_ticks,
        profile_id: profile.to_owned(),
        forks,
        measures: Vec::new(),
    })
}

/// One lab.
pub(super) struct LabV1 {
    directory: tempfile::TempDir,
    /// The Gateway with the installed composition and area registry.
    pub(super) gateway: Gateway,
    /// The Gateway that admits previews.
    pub(super) seamed: Gateway,
    pub(super) app: Router,
    pub(super) consent: EntityId,
    pub(super) request: PreviewRequestV1,
    pub(super) preview_id: EventId,
    /// The factual Timeline of the preview.
    pub(super) parent: TimelineId,
    pub(super) ensemble_id: Ulid,
    pub(super) society: EntityId,
    pub(super) installed: InstalledAdmissionV1,
    mode: GatewayModeProfileIdV1,
}

/// `gateway` with the installed composition, EPF1 and area registry it reads
/// with.
fn read_gateway(gateway: Gateway, installed: &InstalledAdmissionV1, society: EntityId) -> Gateway {
    let port = Arc::new(Installed(installed.clone()));
    let profiles = Arc::new(Profiles(trusted_read(installed)));
    let mut gateway = gateway
        .with_installed_profiles_for_test(profiles)
        .with_admission_inputs_for_test(port, true);
    gateway.counterfactual.evidence.registry = Some(Arc::new(society_registry(society)));
    gateway
}

/// The claim of the ensemble `claim_event_id` as the store holds it.
pub(super) async fn stored_claim(
    gateway: &Gateway,
    claim_event_id: Ulid,
) -> TestResult<StoredClaimV1> {
    let actor = actor()?;
    on_host(gateway, move |host| {
        let events = scan_requests(host)
            .map_err(|error| format!("{error:?}"))?
            .events;
        let entity = events
            .iter()
            .find(|event| event.id.inner() == claim_event_id)
            .ok_or("no claim Event")?
            .entity;
        let query = CounterfactualReadQueryV1 {
            claim_event_id,
            principal_id: Ulid::from_bytes(PRINCIPAL),
            actor: actor.inner(),
        };
        let kind = CounterfactualKindV1::Ensemble;
        locate_claim(host, &CounterfactualTimelinesV1::default(), kind, query)
            .map(|record| StoredClaimV1 {
                claim_event_id,
                entity,
                record,
            })
            .map_err(|error| format!("{error:?}"))
    })
    .await
}

/// The claim's ports, writing the result of member `cut_short` as one that
/// stopped after its generation committed.
struct CutShort<'a> {
    ports: GatewayClaimRunV1<'a>,
    cut_short: Option<u8>,
}

/// `result` as it reads when its suffix stopped.
fn stopped(result: &MemberResultV1) -> MemberResultV1 {
    MemberResultV1 {
        state: MemberStateV1::Incomplete,
        suffix_digest: None,
        failure: Some(FailureV1 {
            code: failure_code_text(FailureCodeV1::CounterfactualIncomplete).to_owned(),
            retryable: false,
        }),
        ..result.clone()
    }
}

impl ClaimStorePortsV1 for CutShort<'_> {
    async fn input_state(&mut self) -> Result<ClaimInputV1, WriteRefusalV1> {
        self.ports.input_state().await
    }

    async fn written_results(&mut self) -> Result<Vec<MemberResultV1>, WriteRefusalV1> {
        self.ports.written_results().await
    }

    async fn consent_stop(&mut self) -> Result<Option<ConsentStopV1>, WriteRefusalV1> {
        self.ports.consent_stop().await
    }

    async fn held_member(&mut self, member: u8) -> Result<HeldMemberV1, WriteRefusalV1> {
        self.ports.held_member(member).await
    }

    async fn append_result(&mut self, result: &MemberResultV1) -> Result<(), WriteRefusalV1> {
        let written = if self.cut_short == Some(result.member) {
            stopped(result)
        } else {
            result.clone()
        };
        self.ports.append_result(&written).await
    }

    async fn write_ensemble_result(&mut self) -> ResultStepV1 {
        self.ports.write_ensemble_result().await
    }

    async fn append_marker(&mut self, marker: &TerminalMarkerV1) -> Result<(), WriteRefusalV1> {
        let mut written = marker.clone();
        if self.cut_short.is_some() {
            written.state = MemberStateV1::Incomplete;
        }
        self.ports.append_marker(&written).await
    }
}

impl<'a> ClaimRunPortsV1 for CutShort<'a> {
    type Member = GatewayMemberPortsV1<'a>;

    fn member_ports(&mut self, member: u8) -> Self::Member {
        self.ports.member_ports(member)
    }
}

/// Run both members of the claim, giving the first `members` their inputs.
async fn run_claim(lab: &LabV1, members: u8, cut_short: Option<u8>) -> TestResult {
    let claim = Arc::new(stored_claim(&lab.gateway, lab.ensemble_id).await?);
    let setup = lab.setup(members, NonZeroU64::MIN.saturating_add(63), BOUNDS);
    let mut ports = CutShort {
        ports: GatewayClaimRunV1::new(&lab.gateway, claim, ParentCheckV1::Skip, setup),
        cut_short,
    };
    let work = HostWorkV1::Counterfactual {
        claim_event_id: lab.ensemble_id,
        members: 2,
    };
    let outcome = ClaimDispatcherV1::<NoReplay>::new(None)
        .run(work, &mut ports, &mut NoPause)
        .await;
    drop(ports);
    assert_eq!(outcome, ClaimOutcomeV1::Marked);
    Ok(())
}

/// The consent the served `gateway` discloses, and a preview request of a new
/// society room under it.
async fn society_request(
    gateway: &Gateway,
    society: EntityId,
    profile: &'static str,
    horizon: u16,
) -> TestResult<(EntityId, PreviewRequestV1)> {
    let app = app_of(gateway.clone());
    let (_, session) = send(&app, "GET", "/v1/session", None, None).await?;
    let consent = session["consents"][0]["consent_ref"].as_str();
    let consent = entity(consent.ok_or("the Principal discloses its consent")?)?;
    let request = on_host(gateway, move |host| {
        let mut request = seeded(host, consent)?;
        request.scenario_room = society_room(host, society, consent, horizon)?;
        request.profile_id = profile.to_owned();
        Ok(request)
    })
    .await?;
    Ok((consent, request))
}

/// Build the lab of `plan`.
pub(super) async fn lab(plan: PlanV1) -> TestResult<LabV1> {
    Box::pin(built(plan)).await
}

/// Admit and commit the preview of `request` under `key`.
async fn preview_of(
    gateway: &Gateway,
    key: &str,
    request: PreviewRequestV1,
) -> TestResult<EventId> {
    let permit = permit(gateway).await?;
    gateway
        .create_decision_preview(permit, key, request)
        .await
        .map(|read| read.preview_id)
        .map_err(|error| format!("{error:?}").into())
}

async fn built(plan: PlanV1) -> TestResult<LabV1> {
    let PlanV1 {
        mode,
        operations,
        run,
        horizon,
        assignments,
        split_consent,
        cut_short,
        memory,
        measured,
    } = plan;
    let directory = tempfile::tempdir()?;
    let gateway = if memory {
        memory_forking_gateway(mode, &operations, split_consent)?
    } else {
        forking_gateway(&directory, mode, &operations, split_consent)?
    };
    let profile = profile_of(mode);
    let society = EntityId::new();
    let (consent, request) = society_request(&gateway, society, profile, horizon).await?;
    let seamed = gateway
        .clone()
        .with_installed_profiles_for_test(Arc::new(Profiles(admitting(profile, None))))
        .with_registration_for_test(true);
    let preview_id = preview_of(&seamed, "preview", request.clone()).await?;
    let room = RoomRevisionRefV1 {
        room_id: request.scenario_room.id,
        revision: request.scenario_room.revision.get(),
        provenance_digest: request.scenario_room.digest,
    };
    let preview = preview_id.inner();
    let (parent, installed) = on_host(&gateway, move |host| {
        let parent = if measured {
            record_observed(host, preview, society)
        } else {
            record_factual(host, preview)
        };
        Ok((parent, installed_admission(host, &room, profile)))
    })
    .await?;
    let gateway = read_gateway(seamed.clone(), &installed, society);
    let permit = gateway
        .authorize_operation(
            GatewayOperationV1::CREATE_ENSEMBLE,
            Some(actor()?),
            None,
            None,
        )
        .await?;
    let mut ensemble = ensemble_request(preview, parent, society, profile, (horizon, assignments));
    if measured {
        measure_body(&mut ensemble, society);
    }
    let ensemble_id = gateway
        .create_counterfactual(permit, "ensemble", ensemble)
        .await
        .map_err(|error| format!("{error:?}"))?
        .claim_event_id;
    let lab = LabV1 {
        directory,
        app: app_of(gateway.clone()),
        gateway,
        seamed,
        consent,
        request,
        preview_id,
        parent,
        ensemble_id,
        society,
        installed,
        mode,
    };
    if let Some(members) = run {
        run_claim(&lab, members, cut_short).await?;
    }
    Ok(lab)
}

impl LabV1 {
    /// What runs the first `members` members of the claim: the area Plugins,
    /// `tick_budget` Ticks a suffix step and graphs within `bounds`.
    pub(super) fn setup(
        &self,
        members: u8,
        tick_budget: NonZeroU64,
        bounds: DependencyGraphBoundsV1,
    ) -> Arc<MemberRunSetupV1> {
        Arc::new(MemberRunSetupV1 {
            registries: Arc::new(SocietyRegistries(self.society)),
            inputs: Arc::new(SocietyInputs {
                installed: self.installed.clone(),
                profile: profile_of(self.mode),
                members,
                bounds,
            }),
            timelines: self.gateway.counterfactual_timelines(),
            tick_budget,
        })
    }

    /// The evidence of the preview alone.
    pub(super) fn alone(&self) -> String {
        format!("/v1/decision-previews/{}/evidence", self.preview_id)
    }

    /// The evidence of the preview with its ensemble.
    pub(super) fn uri(&self) -> String {
        format!("{}?ensemble_id={}", self.alone(), self.ensemble_id)
    }

    /// The router of the lab's Gateway as `change` leaves it.
    pub(super) fn changed(&self, change: impl FnOnce(&mut Gateway)) -> Router {
        let mut gateway = self.gateway.clone();
        change(&mut gateway);
        app_of(gateway)
    }

    /// The path of the lab's store.
    pub(super) fn path(&self) -> TestResult<String> {
        store_path(&self.directory)
    }

    /// The store's directory and a Gateway opened on it anew, for reading
    /// what another connection wrote.
    pub(super) async fn reopened(self) -> TestResult<(tempfile::TempDir, Gateway)> {
        let path = self.path()?;
        let Self {
            directory,
            gateway,
            seamed,
            app,
            installed,
            society,
            mode,
            ..
        } = self;
        let timelines = gateway.counterfactual_timelines();
        let timelines = timelines
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        gateway.shutdown().await?;
        drop((gateway, seamed, app));
        let reopened = read_gateway(open_gateway(path, mode)?, &installed, society);
        *reopened
            .counterfactual_timelines()
            .write()
            .unwrap_or_else(PoisonError::into_inner) = timelines;
        Ok((directory, reopened))
    }

    /// The answer of `uri`, which must be `200`.
    pub(super) async fn read(&self, uri: &str) -> TestResult<Value> {
        read_on(&self.app, uri).await
    }
}

/// The answer of `uri` on `app`, which must be `200`.
pub(super) async fn read_on(app: &Router, uri: &str) -> TestResult<Value> {
    let (status, answer) = send(app, "GET", uri, None, None).await?;
    assert_eq!(status, StatusCode::OK, "{uri} {answer}");
    Ok(answer)
}

/// The status, problem code and `retryable` of `uri` on `app`.
pub(super) async fn refusal_on(app: &Router, uri: &str) -> TestResult<(StatusCode, Value, Value)> {
    let (status, answer) = send(app, "GET", uri, None, None).await?;
    Ok((status, answer["code"].clone(), answer["retryable"].clone()))
}

/// The expected [`refusal_on`].
pub(super) fn refused(
    status: StatusCode,
    code: &str,
    retryable: bool,
) -> (StatusCode, Value, Value) {
    (status, json!(code), json!(retryable))
}

/// The items of the array `value`.
pub(super) fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

/// Every item of the paged member `member` of `uri` on `app`, whose next page
/// the parameter `parameter` asks for with the cursor `next`.
pub(super) async fn joined(
    app: &Router,
    uri: &str,
    (member, next, parameter): (&str, &str, &str),
) -> TestResult<Vec<Value>> {
    let mut items = Vec::new();
    let mut page = uri.to_owned();
    for _ in 0..200 {
        let answer = read_on(app, &page).await?;
        items.extend_from_slice(list(&answer[member]));
        let Some(cursor) = answer[next].as_str() else {
            return Ok(items);
        };
        page = format!("{uri}&{parameter}={cursor}");
    }
    Err("the pages do not end".into())
}

/// Every reaction of `uri` on `app`.
pub(super) async fn reactions(app: &Router, uri: &str) -> TestResult<Vec<Value>> {
    joined(app, uri, ("reactions", "next_cursor", "cursor")).await
}

/// Every knowledge entry of `uri` on `app`.
pub(super) async fn knowledge(app: &Router, uri: &str) -> TestResult<Vec<Value>> {
    let members = ("knowledge", "knowledge_next_cursor", "knowledge_cursor");
    joined(app, uri, members).await
}

/// The Fork Timeline of the member `member`.
pub(super) fn fork_timeline(lab: &LabV1, member: u8) -> TestResult<TimelineId> {
    let child = lab
        .gateway
        .counterfactual_timelines()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .member(lab.ensemble_id, member);
    Ok(child.ok_or("the member has a Fork")?)
}
