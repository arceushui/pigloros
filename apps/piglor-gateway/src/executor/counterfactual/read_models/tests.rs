use pos_core::counterfactual_store::test_fixtures::{facts, frontier_frame, hash};
use pos_core::{
    CanonicalBytes, ErasureReferenceV1, EventDraft, EventId, ForkGenerationV1,
    GatewayModeBindingHostV1, GatewayModeProfileRefV1, Kind,
};
use pos_store::StoreConfig;

use super::*;
use crate::executor::counterfactual::{
    claim_records::{append_member_result, read_member_results, ClaimRefV1, RESULT_EVENT_TYPE},
    commit::{
        sources::{
            tests::{must, parent, Sources},
            RoomSourcesErrorV1,
        },
        ACTOR_ROOT_NAME, CONTENT_EVENT_TYPE,
    },
    ensemble_result::{ensemble_result, MeasureReadingV1},
    held_member::tests::{
        admission_provenance, fork_host, invalidation, invalidation_of, rcf1_fields, Admitted,
    },
    host::open_requests_timeline,
    plan_rebuild::{
        rebuild_committed_member_plan,
        tests::{admission_of, installed},
        ResumeRefusalV1,
    },
    records::{
        fork_operation, replicate_ensemble_id, ConsentRefsV1, EnsembleContentV1,
        EnsembleForkRequestV1, EnsemblePlanRecordV1, EnsembleRequestV1, EventRefV1, ForkContentV1,
        ForkProvenanceV1, ForkRequestV1, InterventionRequestV1, MemberLabelsV1, ParentCutV1,
        PeopleAfterCutV1,
    },
    worker::ClaimEndV1,
};
use crate::host_timelines::actor_results_root;

const ACTOR: u128 = 0x52;
const PRINCIPAL: u128 = 3;
const ENTITY: u128 = 0x0e;
const CUT: u64 = 2;
/// The Tick the committed generation of the shared invalidation reaches.
const TICK: u64 = 17;

/// The plan the shared invalidation commits.
fn plan() -> [u8; 32] {
    *hash(5).as_bytes()
}

fn entity() -> EntityId {
    EntityId::from_ulid(Ulid::from(ENTITY))
}

fn root() -> TimelineId {
    actor_results_root(Ulid::from(ACTOR), 1)
}

fn cut() -> ParentCutV1 {
    ParentCutV1 {
        timeline_id: parent().inner(),
        seq: CUT,
    }
}

fn interventions() -> Vec<InterventionRequestV1> {
    vec![InterventionRequestV1 {
        effective_tick: 5,
        ordinal: 0,
        target_entity_id: Ulid::from(9_u128),
        field: "price".to_owned(),
        value_micro: 1,
        rationale: None,
    }]
}

fn fork_content(replay_claim: RequestedClaimV1) -> ForkContentV1 {
    let request = ForkRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        label: "first".to_owned(),
        interventions: interventions(),
    };
    ForkContentV1 {
        request_digest: must(request.request_digest()),
        request,
        plan_digest: plan(),
        consent_epoch: 42,
        consent_decision_digest: [0x77; 32],
        replay_claim,
    }
}

fn ensemble_member(label: &str, condition: ConditionV1) -> EnsembleForkRequestV1 {
    EnsembleForkRequestV1 {
        label: label.to_owned(),
        condition,
        interventions: interventions(),
    }
}

fn ensemble_content(replay_claim: RequestedClaimV1) -> EnsembleContentV1 {
    let request = EnsembleRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        forks: vec![
            ensemble_member("calm", ConditionV1::Ordinary),
            ensemble_member("shock", ConditionV1::Adversarial),
        ],
        measures: Vec::new(),
    };
    let record = planned(&request);
    EnsembleContentV1 {
        request_digest: must(request.request_digest()),
        request,
        ensemble_plan_digest: record.digest(),
        plan: record,
        consent_epoch: 42,
        consent_decision_digest: [0x77; 32],
        replay_claim,
    }
}

/// The plan record the request gives under the claim's entity.
fn planned(request: &EnsembleRequestV1) -> EnsemblePlanRecordV1 {
    EnsemblePlanRecordV1::launch(
        request,
        replicate_ensemble_id(entity().inner()),
        &[plan(), [0x13; 32]],
    )
}

fn fork_of(replay_claim: RequestedClaimV1) -> StoredContentV1 {
    StoredContentV1::Fork(fork_content(replay_claim))
}

fn ensemble_of(replay_claim: RequestedClaimV1) -> StoredContentV1 {
    StoredContentV1::Ensemble(ensemble_content(replay_claim))
}

const RECORDING_PROFILE: &str = "recorded-local-v1";

fn recorded_fork() -> StoredContentV1 {
    let mut content = fork_content(RequestedClaimV1::Exact);
    content.request.profile_id = RECORDING_PROFILE.to_owned();
    content.request_digest = must(content.request.request_digest());
    StoredContentV1::Fork(content)
}

fn recorded_ensemble() -> StoredContentV1 {
    let mut content = ensemble_content(RequestedClaimV1::Exact);
    content.request.profile_id = RECORDING_PROFILE.to_owned();
    content.request_digest = must(content.request.request_digest());
    content.plan = planned(&content.request);
    content.ensemble_plan_digest = content.plan.digest();
    StoredContentV1::Ensemble(content)
}

/// The digest of the binding the host's store records.
fn bound_digest(host: &mut ErasureExecutionHostV1) -> [u8; 32] {
    let history = must(host.gateway_mode_binding().load_mode_binding_history());
    let entry = must(history.last().ok_or("unbound host"));
    entry.record().profile().profile_digest()
}

fn record_of(
    content: &StoredContentV1,
    room: RoomRevisionRefV1,
    content_event: EventId,
    mode_profile_digest: [u8; 32],
) -> ClaimRecordV1 {
    let (kind, member_count) = match content {
        StoredContentV1::Fork(_) => (CounterfactualKindV1::Fork, 1),
        StoredContentV1::Ensemble(_) => (CounterfactualKindV1::Ensemble, 2),
    };
    ClaimRecordV1 {
        kind,
        principal_id: Ulid::from(PRINCIPAL),
        actor_entity_id: Ulid::from(ACTOR),
        preview_id: Ulid::from(6_u128),
        scenario_room: room,
        parent_cut: cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        profile_digest: [0x22; 32],
        trust_policy_digest: [0x33; 32],
        consent_refs: ConsentRefsV1 {
            room: Ulid::from(1_u128),
            grant: Ulid::from(2_u128),
        },
        member_count,
        request_content_ref: EventRefV1 {
            timeline_id: root().inner(),
            event_id: content_event.inner(),
        },
        mode_profile_digest,
    }
}

fn append(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    (entity, event_type, payload): (EntityId, &str, Vec<u8>),
    cause: Option<EventId>,
) -> EventId {
    let mut draft = EventDraft::new(
        entity,
        Kind::new(event_type),
        CanonicalBytes::from_vec(payload),
    );
    draft.causation_id = cause;
    let mut commands = must(host.command_sender());
    let appended = must(commands.append(timeline, &[draft]));
    must(appended.into_iter().next().ok_or("no Event")).id
}

fn provenance() -> ForkProvenanceV1 {
    ForkProvenanceV1 {
        descriptor_hash: [0x61; 32],
        parent_logical_head_seq: CUT,
        parent_logical_head_digest: [0x62; 32],
        tick_boundary_seq: CUT,
        scheduler_seed: [4; 32],
        plugin_composition_hash: [0x63; 32],
    }
}

fn failure(code: &str) -> FailureV1 {
    FailureV1 {
        code: code.to_owned(),
        retryable: false,
    }
}

fn view(label: &str, state: LifecycleV1) -> ForkMemberViewV1 {
    ForkMemberViewV1 {
        label: label.to_owned(),
        state,
        timeline_id: None,
        fork_generation: None,
        recomputed_through_tick: None,
        failure: None,
        counterfactual_claim: "profile-recomputation",
    }
}

fn running(label: &str, child: TimelineId) -> ForkMemberViewV1 {
    ForkMemberViewV1 {
        timeline_id: Some(child.inner()),
        ..view(label, LifecycleV1::Forking)
    }
}

/// The mode binding a fixture's claim commits under.
#[derive(Clone, Copy)]
struct BoundMode {
    profile: GatewayModeProfileIdV1,
    /// The profile's served text.
    id: &'static str,
    epoch: u8,
}

/// The binding a fixture's host starts with.
const FIRST_BINDING: BoundMode = BoundMode {
    profile: GatewayModeProfileIdV1::Local,
    id: "gateway-mode-local-v1",
    epoch: 1,
};

/// The binding after one migration.
const MIGRATED_BINDING: BoundMode = BoundMode {
    profile: GatewayModeProfileIdV1::AirGapped,
    id: "gateway-mode-air-gapped-v1",
    epoch: 2,
};

/// One deterministic CBOR text item of at most 255 bytes.
fn text_item(text: &str) -> Vec<u8> {
    let length = must(u8::try_from(text.len()));
    let mut item = if length < 24 {
        vec![0x60 + length]
    } else {
        vec![0x78, length]
    };
    item.extend_from_slice(text.as_bytes());
    item
}

/// The text item of a digest in lowercase hex.
fn hex_item(digest: &[u8; 32]) -> Vec<u8> {
    text_item(blake3::Hash::from_bytes(*digest).to_hex().as_str())
}

/// The provenance digest built byte by byte, from the stored claim payload, the
/// request digest, the disclosed result digests by member and the claim's mode
/// binding.
fn hand_built_digest(
    record: &ClaimRecordV1,
    claim: Ulid,
    request_digest: [u8; 32],
    results: &BTreeMap<u8, [u8; 32]>,
    mode: BoundMode,
) -> [u8; 32] {
    let kind = match record.kind {
        CounterfactualKindV1::Fork => "fork",
        CounterfactualKindV1::Ensemble => "ensemble",
    };
    let claim_digest = blake3::hash(&must(record.to_payload()));
    let mut bytes = b"PiglorOS.GatewayForkProvenance.v1\0".to_vec();
    bytes.push(0x8b);
    bytes.extend(text_item("host-derived"));
    bytes.extend(text_item(kind));
    bytes.extend(text_item(&record.principal_id.to_string()));
    bytes.extend(text_item(&record.actor_entity_id.to_string()));
    bytes.extend(text_item(&claim.to_string()));
    bytes.extend(hex_item(claim_digest.as_bytes()));
    bytes.extend(hex_item(&request_digest));
    bytes.push(0x80 + record.member_count);
    for member in 0..record.member_count {
        let result = results.get(&member);
        bytes.extend(result.map_or_else(|| vec![0xf6], hex_item));
    }
    bytes.extend(text_item(mode.id));
    bytes.extend(hex_item(&record.mode_profile_digest));
    bytes.push(mode.epoch);
    *blake3::hash(&bytes).as_bytes()
}

/// A host holding one claim, its content, its room and its parent.
struct Fixture {
    sources: Sources,
    timelines: CounterfactualTimelinesV1,
    record: ClaimRecordV1,
    claim: Ulid,
    request_digest: [u8; 32],
    /// The disclosed digest of each member's written result.
    results: BTreeMap<u8, [u8; 32]>,
    mode: BoundMode,
}

impl Fixture {
    fn edited(
        config: StoreConfig,
        content: &StoredContentV1,
        edit: impl FnOnce(&mut ClaimRecordV1),
    ) -> Self {
        let sources = Sources::on(fork_host(config));
        Self::on(sources, FIRST_BINDING, content, edit)
    }

    /// A claim committed after the store migrated to the air-gapped profile.
    fn migrated(config: StoreConfig, content: &StoredContentV1) -> Self {
        let mut sources = Sources::on(fork_host(config));
        let binding = sources.host.gateway_mode_binding();
        let current = must(binding.load_mode_binding());
        let from = must(current.ok_or("unbound host")).profile().clone();
        let to = must(GatewayModeProfileRefV1::try_new(
            MIGRATED_BINDING.id,
            [0x7a; 32],
        ));
        let permit = must(GatewayModeBindingHostV1::new().authorize_migration(from, to));
        must(binding.migrate_mode(permit));
        Self::on(sources, MIGRATED_BINDING, content, |_| {})
    }

    fn on(
        mut sources: Sources,
        mode: BoundMode,
        content: &StoredContentV1,
        edit: impl FnOnce(&mut ClaimRecordV1),
    ) -> Self {
        must(open_requests_timeline(&mut sources.host));
        {
            let mut commands = must(sources.host.command_sender());
            let owner = EntityId::from_ulid(Ulid::from(ACTOR));
            must(commands.create_owned_root_with_id(root(), ACTOR_ROOT_NAME, owner));
        }
        let content_event = append(
            &mut sources.host,
            root(),
            (entity(), CONTENT_EVENT_TYPE, must(content.to_payload())),
            None,
        );
        let digest = bound_digest(&mut sources.host);
        let mut record = record_of(content, sources.room.clone(), content_event, digest);
        edit(&mut record);
        let claim = append(
            &mut sources.host,
            counterfactual_requests_timeline(),
            (entity(), REQUEST_EVENT_TYPE, must(record.to_payload())),
            None,
        );
        Self {
            sources,
            timelines: CounterfactualTimelinesV1::default(),
            record,
            claim: claim.inner(),
            request_digest: content.request_digest(),
            results: BTreeMap::new(),
            mode,
        }
    }

    fn over(config: StoreConfig, content: &StoredContentV1) -> Self {
        Self::edited(config, content, |_| {})
    }

    fn fork() -> Self {
        Self::over(StoreConfig::Memory, &fork_of(RequestedClaimV1::Exact))
    }

    fn ensemble() -> Self {
        Self::over(StoreConfig::Memory, &ensemble_of(RequestedClaimV1::Exact))
    }

    fn query(&self) -> CounterfactualReadQueryV1 {
        CounterfactualReadQueryV1 {
            claim_event_id: self.claim,
            principal_id: Ulid::from(PRINCIPAL),
            actor: self.record.actor_entity_id,
        }
    }

    fn read_fork(&mut self) -> Result<ForkViewV1, CounterfactualReadErrorV1> {
        let query = self.query();
        read_fork(&mut self.sources.host, &self.timelines, query)
    }

    fn read_ensemble(&mut self) -> Result<EnsembleViewV1, CounterfactualReadErrorV1> {
        let query = self.query();
        read_ensemble(&mut self.sources.host, &self.timelines, query)
    }

    fn locate(
        &mut self,
        kind: CounterfactualKindV1,
        query: CounterfactualReadQueryV1,
    ) -> Result<ClaimRecordV1, CounterfactualReadErrorV1> {
        locate_claim(&mut self.sources.host, &self.timelines, kind, query)
    }

    fn start(&mut self, member: u8) -> TimelineId {
        let operation = ErasureReferenceV1::from_digest(fork_operation(self.claim, member));
        let child = {
            let mut commands = must(self.sources.host.command_sender());
            must(commands.fork_timeline_identified(
                operation,
                parent(),
                Seq::from_u64(CUT),
                "member",
            ))
            .id()
        };
        self.timelines.insert_member(self.claim, member, child);
        child
    }

    fn publish(&mut self, child: TimelineId) {
        let mut commands = must(self.sources.host.command_sender());
        let published = must(commands.with_counterfactual_store(child, |ports| {
            ports.publish_counterfactual_facts(child, facts())
        }));
        assert_eq!(published.map(|at| at.generation), Ok(0));
    }

    fn commit(&mut self, child: TimelineId) {
        let command = invalidation(child);
        let mut commands = must(self.sources.host.command_sender());
        let outcome = must(commands.with_counterfactual_store(child, |ports| {
            ports.commit_counterfactual_invalidation(&command)
        }));
        assert!(outcome.is_ok(), "{outcome:?}");
    }

    fn cause(&self) -> EventId {
        EventId::from_ulid(self.claim)
    }

    fn complete(&self, member: u8, child: TimelineId) -> MemberResultV1 {
        MemberResultV1 {
            claim_event_id: self.claim,
            member,
            state: MemberStateV1::Complete,
            timeline_id: Some(child.inner()),
            fork_generation: Some(1),
            committed_through_tick: Some(TICK),
            suffix_digest: Some([0x5a; 32]),
            cfr1_digest: Some([0x5b; 32]),
            failure: None,
            fork_provenance: Some(provenance()),
            labels: MemberLabelsV1::default(),
            ensemble: None,
        }
    }

    fn incomplete(&self, member: u8, child: TimelineId, code: &str) -> MemberResultV1 {
        MemberResultV1 {
            state: MemberStateV1::Incomplete,
            suffix_digest: None,
            failure: Some(failure(code)),
            ..self.complete(member, child)
        }
    }

    fn failed(&self, member: u8, code: &str) -> MemberResultV1 {
        MemberResultV1 {
            claim_event_id: self.claim,
            member,
            state: MemberStateV1::Failed,
            timeline_id: None,
            fork_generation: None,
            committed_through_tick: None,
            suffix_digest: None,
            cfr1_digest: None,
            failure: Some(failure(code)),
            fork_provenance: None,
            labels: MemberLabelsV1::default(),
            ensemble: None,
        }
    }

    /// Write `result` as the worker does, and read back every written result.
    fn append(&mut self, result: &MemberResultV1) -> Vec<MemberResultV1> {
        let claim = ClaimRefV1 {
            claim_event_id: self.claim,
            entity: entity(),
            record: &self.record,
        };
        must(append_member_result(
            &mut self.sources.host,
            claim,
            result,
            100,
        ));
        must(read_member_results(&mut self.sources.host, claim))
    }

    fn ended(&self, member: u8, child: TimelineId, state: MemberStateV1) -> MemberResultV1 {
        match state {
            MemberStateV1::Complete => self.complete(member, child),
            MemberStateV1::Incomplete => self.incomplete(member, child, "append-conflict"),
            MemberStateV1::Failed => self.failed(member, "append-conflict"),
        }
    }

    fn plant_result(&mut self, entity: EntityId, payload: Vec<u8>, cause: Option<EventId>) {
        let event = (entity, RESULT_EVENT_TYPE, payload);
        append(&mut self.sources.host, root(), event, cause);
    }

    fn write(&mut self, result: &MemberResultV1) {
        let cause = Some(self.cause());
        let payload = must(result.to_payload());
        let digest = *blake3::hash(&result.disclosed_bytes()).as_bytes();
        self.results.insert(result.member, digest);
        self.plant_result(entity(), payload, cause);
    }

    fn hand_built(&self) -> [u8; 32] {
        hand_built_digest(
            &self.record,
            self.claim,
            self.request_digest,
            &self.results,
            self.mode,
        )
    }

    /// The generation and digest of the Ensemble read, whose digest is the
    /// hand-built one.
    fn ensemble_progress(&mut self) -> (u64, [u8; 32]) {
        let resource = must(self.read_ensemble()).resource;
        assert_eq!(resource.provenance_digest, self.hand_built());
        (resource.generation, resource.provenance_digest)
    }

    /// Drop the file store and open it again, rebuilding the member's Fork.
    fn restart(&mut self, path: &str, child: TimelineId) {
        self.sources.host = fork_host(StoreConfig::Memory);
        self.sources.host = fork_host(StoreConfig::Sqlite {
            path: path.to_owned(),
        });
        self.timelines = CounterfactualTimelinesV1::default();
        self.timelines.insert_member(self.claim, 0, child);
    }

    fn plant_marker(&mut self, entity: EntityId, payload: Vec<u8>, cause: EventId) {
        let event = (entity, TERMINAL_EVENT_TYPE, payload);
        let timeline = counterfactual_requests_timeline();
        append(&mut self.sources.host, timeline, event, Some(cause));
    }

    fn marker(&self, state: MemberStateV1, code: Option<&str>) -> TerminalMarkerV1 {
        TerminalMarkerV1 {
            claim_event_id: self.claim,
            state,
            code: code.map(str::to_owned),
        }
    }

    fn mark(&mut self, state: MemberStateV1, code: Option<&str>) {
        let payload = must(self.marker(state, code).to_payload());
        let cause = self.cause();
        self.plant_marker(entity(), payload, cause);
    }

    fn resource(&self, replay_claim: RequestedClaimV1) -> CounterfactualResourceV1 {
        CounterfactualResourceV1 {
            claim_event_id: self.claim,
            claim: self.record.clone(),
            mode_profile: ClaimModeProfileV1 {
                profile: self.mode.profile,
                digest: self.record.mode_profile_digest,
                binding_epoch: must(NonZeroU64::try_from(u64::from(self.mode.epoch))),
            },
            replay_claim,
            tier: "strict",
            people_after_cut: "absent",
            generation: 1 + must(u64::try_from(self.results.len())),
            provenance_digest: self.hand_built(),
        }
    }

    fn room_correlation_id(&mut self) -> [u8; 16] {
        let room = &self.record.scenario_room;
        let descriptor = must(bound_revision::<RoomStoreErrorV1>(
            &mut self.sources.host,
            EntityId::from_ulid(room.room_id),
            room.revision,
            room.provenance_digest,
        ));
        *descriptor.correlation_id().as_bytes()
    }

    fn fork_view(&mut self, member: ForkMemberViewV1) -> ForkViewV1 {
        ForkViewV1 {
            resource: self.resource(RequestedClaimV1::Exact),
            member,
            correlation_id: self.room_correlation_id(),
        }
    }

    fn ensemble_view(
        &self,
        state: LifecycleV1,
        replay_claim: RequestedClaimV1,
        [first, second]: [ForkMemberViewV1; 2],
    ) -> EnsembleViewV1 {
        EnsembleViewV1 {
            resource: self.resource(replay_claim),
            state,
            counterfactual_claim: "profile-recomputation",
            forks: vec![
                EnsembleForkViewV1 {
                    condition: ConditionV1::Ordinary,
                    condition_index: 0,
                    replicate_index: 0,
                    control_check: false,
                    member: first,
                },
                EnsembleForkViewV1 {
                    condition: ConditionV1::Adversarial,
                    condition_index: 1,
                    replicate_index: 0,
                    control_check: false,
                    member: second,
                },
            ],
        }
    }
}

/// A claim whose record and content name the recording profile.
fn under_recording_profile(content: &StoredContentV1) -> Fixture {
    Fixture::edited(StoreConfig::Memory, content, |record| {
        record.profile_id = RECORDING_PROFILE.to_owned();
    })
}

#[test]
fn a_fork_under_a_recording_profile_reads_as_a_recorded_counterfactual() {
    let mut fixture = under_recording_profile(&recorded_fork());
    let view = must(fixture.read_fork());
    assert_eq!(
        (view.resource.tier, view.member.counterfactual_claim),
        ("recorded", "recorded-counterfactual")
    );
}

#[test]
fn an_ensemble_under_a_recording_profile_reads_as_a_recorded_counterfactual() {
    let mut fixture = under_recording_profile(&recorded_ensemble());
    let view = must(fixture.read_ensemble());
    assert_eq!(
        (view.resource.tier, view.counterfactual_claim),
        ("recorded", "recorded-counterfactual")
    );
    let claims: Vec<_> = view
        .forks
        .iter()
        .map(|fork| fork.member.counterfactual_claim)
        .collect();
    assert_eq!(claims, ["recorded-counterfactual"; 2]);
}

/// What a written result of a claim under a recording profile is labelled.
const RECORDED_LABELS: MemberLabelsV1 = MemberLabelsV1 {
    counterfactual_claim: CounterfactualClaimV1::RecordedCounterfactual,
    tier: ReplayTierV1::Recorded,
    people_after_cut: PeopleAfterCutV1::Absent,
    stop_reason: None,
};

/// A completed, a stopped and a failed member.
const ENDS: [MemberStateV1; 3] = [
    MemberStateV1::Complete,
    MemberStateV1::Incomplete,
    MemberStateV1::Failed,
];

#[test]
fn an_ended_fork_under_a_recording_profile_stays_a_recorded_counterfactual() {
    for state in ENDS {
        let mut fixture = under_recording_profile(&recorded_fork());
        let child = fixture.start(0);
        let result = fixture.ended(0, child, state);
        let written = fixture.append(&result);
        let labels: Vec<_> = written.iter().map(|result| result.labels).collect();
        assert_eq!(labels, [RECORDED_LABELS]);
        fixture.mark(state, None);
        let view = must(fixture.read_fork());
        assert_eq!(
            (
                view.member.state,
                view.resource.tier,
                view.member.counterfactual_claim
            ),
            (
                LifecycleV1::from(state),
                "recorded",
                "recorded-counterfactual"
            )
        );
    }
}

#[test]
fn an_ended_ensemble_under_a_recording_profile_stays_a_recorded_counterfactual() {
    for state in ENDS {
        let content = recorded_ensemble();
        let StoredContentV1::Ensemble(stored) = &content else {
            std::panic::resume_unwind(Box::new("expected an ensemble"));
        };
        let mut fixture = under_recording_profile(&content);
        let mut written = Vec::new();
        for member in [0, 1] {
            let child = fixture.start(member);
            let result = fixture.ended(member, child, state);
            written = fixture.append(&result);
        }
        let labels: Vec<_> = written.iter().map(|result| result.labels).collect();
        assert_eq!(labels, [RECORDED_LABELS; 2]);
        fixture.mark(state, None);
        let view = must(fixture.read_ensemble());
        assert_eq!(
            (view.resource.tier, view.counterfactual_claim),
            ("recorded", "recorded-counterfactual")
        );
        let forks: Vec<_> = view
            .forks
            .iter()
            .map(|fork| (fork.member.state, fork.member.counterfactual_claim))
            .collect();
        assert_eq!(
            forks,
            [(LifecycleV1::from(state), "recorded-counterfactual"); 2]
        );

        let results = written
            .into_iter()
            .map(|result| (result.member, result))
            .collect();
        let reading = MeasureReadingV1::Values(BTreeMap::new());
        let summary = ensemble_result(fixture.claim, &stored.plan, &results, &reading);
        let labelled = summary.map(|summary| {
            let claims: Vec<_> = summary
                .members
                .iter()
                .map(|member| member.counterfactual_claim)
                .collect();
            (summary.tier, claims)
        });
        let claims = vec![CounterfactualClaimV1::RecordedCounterfactual; 2];
        assert_eq!(labelled, Some((ReplayTierV1::Recorded, claims)));
    }
}

#[test]
fn an_ensemble_claims_what_its_weakest_fork_claims() {
    for weaker in [0, 1] {
        let mut fixture = Fixture::ensemble();
        for member in [0, 1] {
            let child = fixture.start(member);
            let mut result = fixture.complete(member, child);
            if member == weaker {
                result.labels.counterfactual_claim = CounterfactualClaimV1::RecordedCounterfactual;
            }
            fixture.write(&result);
        }
        fixture.mark(MemberStateV1::Complete, None);
        let view = must(fixture.read_ensemble());
        assert_eq!(
            (view.resource.tier, view.counterfactual_claim),
            ("strict", "recorded-counterfactual")
        );
        let claims: Vec<_> = view
            .forks
            .iter()
            .map(|fork| fork.member.counterfactual_claim)
            .collect();
        let mut expected = ["profile-recomputation"; 2];
        expected[usize::from(weaker)] = "recorded-counterfactual";
        assert_eq!(claims, expected);
    }
}

fn assert_fork_stages(config: StoreConfig) {
    let mut fixture = Fixture::over(config, &fork_of(RequestedClaimV1::Exact));
    let admitted = fixture.fork_view(view("first", LifecycleV1::Admitted));
    assert_eq!(fixture.read_fork(), Ok(admitted.clone()));
    let child = fixture.start(0);
    let started = fixture.fork_view(running("first", child));
    assert_eq!(fixture.read_fork(), Ok(started.clone()));
    assert_eq!(started.resource, admitted.resource);
    fixture.publish(child);
    assert_eq!(fixture.read_fork(), Ok(started));
    fixture.commit(child);
    let committed = fixture.fork_view(ForkMemberViewV1 {
        fork_generation: Some(1),
        recomputed_through_tick: Some(TICK),
        ..running("first", child)
    });
    assert_eq!(committed.resource.generation, 1);
    assert_eq!(fixture.read_fork(), Ok(committed.clone()));
    let result = fixture.complete(0, child);
    fixture.write(&result);
    // A stored result is not reported before the claim's marker.
    assert_eq!(fixture.read_fork(), Ok(committed));
    fixture.mark(MemberStateV1::Complete, None);
    let complete = fixture.fork_view(ForkMemberViewV1 {
        fork_generation: Some(1),
        recomputed_through_tick: Some(TICK),
        state: LifecycleV1::Complete,
        ..running("first", child)
    });
    assert_eq!(fixture.read_fork(), Ok(complete));
}

#[test]
fn a_fork_is_read_at_each_stage() {
    assert_fork_stages(StoreConfig::Memory);
}

#[test]
fn a_fork_is_read_at_each_stage_over_sqlite() {
    assert_fork_stages(StoreConfig::SqliteInMemory);
}

#[test]
fn an_ended_fork_is_at_generation_two_with_its_result_in_the_digest() {
    for state in [
        MemberStateV1::Complete,
        MemberStateV1::Incomplete,
        MemberStateV1::Failed,
    ] {
        let mut fixture = Fixture::fork();
        let admitted = must(fixture.read_fork()).resource;
        let child = fixture.start(0);
        let forking = must(fixture.read_fork()).resource;
        assert_eq!((admitted.generation, forking.generation), (1, 1));
        assert_eq!(admitted.provenance_digest, fixture.hand_built());
        assert_eq!(forking.provenance_digest, admitted.provenance_digest);

        let result = fixture.ended(0, child, state);
        fixture.write(&result);
        let unmarked = must(fixture.read_fork()).resource;
        assert_eq!(unmarked, forking);
        fixture.mark(state, None);
        let ended = must(fixture.read_fork()).resource;
        assert_eq!(ended.generation, 2);
        assert_eq!(ended.provenance_digest, fixture.hand_built());
        assert_ne!(ended.provenance_digest, admitted.provenance_digest);
    }
}

#[test]
fn a_claim_under_a_later_binding_hashes_that_profile_and_epoch() {
    for config in [StoreConfig::Memory, StoreConfig::SqliteInMemory] {
        let mut fixture = Fixture::migrated(config, &fork_of(RequestedClaimV1::Exact));
        let expected = fixture.fork_view(view("first", LifecycleV1::Admitted));
        assert_eq!(fixture.read_fork(), Ok(expected));
    }
}

#[test]
fn a_fork_keeps_its_generation_and_digest_across_a_restart() {
    for (ended, generation) in [(false, 1), (true, 2)] {
        let directory = must(tempfile::tempdir());
        let path = directory.path().join("restart.db");
        let text = must(path.to_str().ok_or("temporary path is not UTF-8")).to_owned();
        let config = StoreConfig::Sqlite { path: text.clone() };
        let mut fixture = Fixture::over(config, &fork_of(RequestedClaimV1::Exact));
        let child = fixture.start(0);
        if ended {
            let result = fixture.complete(0, child);
            fixture.write(&result);
            fixture.mark(MemberStateV1::Complete, None);
        }
        let before = fixture.read_fork();
        fixture.restart(&text, child);
        assert_eq!(fixture.read_fork(), before);
        assert_eq!(before.map(|fork| fork.resource.generation), Ok(generation));
    }
}

fn assert_ensemble_stages(config: StoreConfig) {
    let mut fixture = Fixture::over(config, &ensemble_of(RequestedClaimV1::Exact));
    let admitted = [
        view("calm", LifecycleV1::Admitted),
        view("shock", LifecycleV1::Admitted),
    ];
    let expected = fixture.ensemble_view(LifecycleV1::Admitted, RequestedClaimV1::Exact, admitted);
    assert_eq!(fixture.read_ensemble(), Ok(expected));

    let second = fixture.start(1);
    let one_started = [
        view("calm", LifecycleV1::Admitted),
        running("shock", second),
    ];
    let expected =
        fixture.ensemble_view(LifecycleV1::Forking, RequestedClaimV1::Exact, one_started);
    assert_eq!(fixture.read_ensemble(), Ok(expected));

    let first = fixture.start(0);
    let result = fixture.complete(0, first);
    fixture.write(&result);
    let complete = ForkMemberViewV1 {
        state: LifecycleV1::Complete,
        fork_generation: Some(1),
        recomputed_through_tick: Some(TICK),
        ..running("calm", first)
    };
    let one_ended = [complete.clone(), running("shock", second)];
    let expected = fixture.ensemble_view(LifecycleV1::Forking, RequestedClaimV1::Exact, one_ended);
    assert_eq!(fixture.read_ensemble(), Ok(expected));

    let result = fixture.incomplete(1, second, "counterfactual-incomplete");
    fixture.write(&result);
    let incomplete = ForkMemberViewV1 {
        state: LifecycleV1::Incomplete,
        fork_generation: Some(1),
        recomputed_through_tick: Some(TICK),
        failure: Some(failure("counterfactual-incomplete")),
        ..running("shock", second)
    };
    // Every Fork ended, and the ensemble is not finished without its marker.
    let ended = [complete, incomplete];
    let unmarked = fixture.ensemble_view(
        LifecycleV1::Forking,
        RequestedClaimV1::StructuralOnly,
        ended.clone(),
    );
    assert_eq!(fixture.read_ensemble(), Ok(unmarked));
    fixture.mark(MemberStateV1::Incomplete, None);
    let expected = fixture.ensemble_view(
        LifecycleV1::Incomplete,
        RequestedClaimV1::StructuralOnly,
        ended,
    );
    assert_eq!(fixture.read_ensemble(), Ok(expected));
}

#[test]
fn an_ensemble_is_read_at_each_stage() {
    assert_ensemble_stages(StoreConfig::Memory);
}

#[test]
fn an_ensemble_is_read_at_each_stage_over_sqlite() {
    assert_ensemble_stages(StoreConfig::SqliteInMemory);
}

#[test]
fn an_ensemble_gains_one_generation_for_each_ended_member_in_any_order() {
    let states = [
        MemberStateV1::Complete,
        MemberStateV1::Incomplete,
        MemberStateV1::Failed,
    ];
    let pairs = states
        .into_iter()
        .flat_map(|first| states.map(|second| [first, second]));
    for pair in pairs {
        for order in [[0_u8, 1], [1, 0]] {
            let mut fixture = Fixture::ensemble();
            let children = [fixture.start(0), fixture.start(1)];
            let before = fixture.ensemble_progress();
            let [between, after] = [0, 1].map(|at| {
                let member = order[at];
                let child = children[usize::from(member)];
                let result = fixture.ended(member, child, pair[at]);
                fixture.write(&result);
                fixture.ensemble_progress()
            });
            assert_eq!((before.0, between.0, after.0), (1, 2, 3));
            assert_ne!(before.1, between.1);
            assert_ne!(between.1, after.1);
            assert_ne!(before.1, after.1);

            fixture.mark(ensemble_state(&pair), None);
            assert_eq!(fixture.ensemble_progress(), after);
        }
    }
}

#[test]
fn an_ensemble_whose_forks_all_completed_is_complete() {
    let mut fixture = Fixture::ensemble();
    for member in [0, 1] {
        let child = fixture.start(member);
        let result = fixture.complete(member, child);
        fixture.write(&result);
    }
    fixture.mark(MemberStateV1::Complete, None);
    let read = fixture
        .read_ensemble()
        .map(|ensemble| (ensemble.state, ensemble.resource.replay_claim));
    assert_eq!(read, Ok((LifecycleV1::Complete, RequestedClaimV1::Exact)));
}

#[test]
fn an_ensemble_with_a_completed_and_a_failed_fork_is_incomplete() {
    let mut fixture = Fixture::ensemble();
    let first = fixture.start(0);
    let result = fixture.complete(0, first);
    fixture.write(&result);
    let result = fixture.failed(1, "append-conflict");
    fixture.write(&result);
    fixture.mark(MemberStateV1::Incomplete, None);
    let complete = ForkMemberViewV1 {
        state: LifecycleV1::Complete,
        fork_generation: Some(1),
        recomputed_through_tick: Some(TICK),
        ..running("calm", first)
    };
    let failed = ForkMemberViewV1 {
        failure: Some(failure("append-conflict")),
        ..view("shock", LifecycleV1::Failed)
    };
    let expected = fixture.ensemble_view(
        LifecycleV1::Incomplete,
        RequestedClaimV1::StructuralOnly,
        [complete, failed],
    );
    assert_eq!(fixture.read_ensemble(), Ok(expected));
}

#[test]
fn an_ensemble_with_a_fork_still_to_start_is_forking() {
    let mut fixture = Fixture::ensemble();
    let result = fixture.failed(0, "append-conflict");
    fixture.write(&result);
    let failed = ForkMemberViewV1 {
        failure: Some(failure("append-conflict")),
        ..view("calm", LifecycleV1::Failed)
    };
    let expected = fixture.ensemble_view(
        LifecycleV1::Forking,
        RequestedClaimV1::StructuralOnly,
        [failed, view("shock", LifecycleV1::Admitted)],
    );
    assert_eq!(fixture.read_ensemble(), Ok(expected));
}

#[test]
fn an_ensemble_of_failed_forks_is_failed_with_the_weakest_claim() {
    for codes in [
        ["incompatible-profile", "artifact-missing"],
        ["artifact-missing", "incompatible-profile"],
    ] {
        let mut fixture = Fixture::ensemble();
        for (member, code) in [0, 1].into_iter().zip(codes) {
            let result = fixture.failed(member, code);
            fixture.write(&result);
        }
        fixture.mark(MemberStateV1::Failed, None);
        let failed = |label: &str, code: &str| ForkMemberViewV1 {
            failure: Some(failure(code)),
            ..view(label, LifecycleV1::Failed)
        };
        let [first, second] = codes;
        let expected = fixture.ensemble_view(
            LifecycleV1::Failed,
            RequestedClaimV1::IncompatibleProfile,
            [failed("calm", first), failed("shock", second)],
        );
        assert_eq!(fixture.read_ensemble(), Ok(expected));
    }
}

#[test]
fn each_member_result_gives_its_replay_claim() {
    use RequestedClaimV1::{
        Exact, ExactAuthoritativeWithRedactedViews as Redacted, IncompatibleProfile,
        StructuralOnly, UnverifiableArtifactsMissing as Missing,
    };

    let stopped = [
        (Exact, StructuralOnly),
        (Redacted, StructuralOnly),
        (StructuralOnly, StructuralOnly),
        (Missing, Missing),
        (IncompatibleProfile, IncompatibleProfile),
    ];
    for (requested, expected) in stopped {
        let mut fixture = Fixture::over(StoreConfig::Memory, &fork_of(requested));
        let child = fixture.start(0);
        let result = fixture.incomplete(0, child, "append-conflict");
        fixture.write(&result);
        fixture.mark(MemberStateV1::Incomplete, None);
        let read = fixture
            .read_fork()
            .map(|fork| (fork.member.state, fork.resource.replay_claim));
        assert_eq!(read, Ok((LifecycleV1::Incomplete, expected)));
    }
    let failed = [
        ("incompatible-profile", IncompatibleProfile),
        ("artifact-missing", Missing),
        ("input-deleted", Missing),
        ("consent-invalid", StructuralOnly),
    ];
    for (code, expected) in failed {
        let mut fixture = Fixture::fork();
        let result = fixture.failed(0, code);
        fixture.write(&result);
        fixture.mark(MemberStateV1::Failed, None);
        let read = fixture
            .read_fork()
            .map(|fork| (fork.member.state, fork.resource.replay_claim));
        assert_eq!(read, Ok((LifecycleV1::Failed, expected)));
    }
    for code in ["artifact-missing", "input-deleted"] {
        let requested = IncompatibleProfile;
        assert_eq!(failed_claim(requested, code), IncompatibleProfile);
    }
    let mut fixture = Fixture::over(StoreConfig::Memory, &fork_of(Redacted));
    let child = fixture.start(0);
    let result = fixture.complete(0, child);
    fixture.write(&result);
    fixture.mark(MemberStateV1::Complete, None);
    let read = fixture.read_fork().map(|fork| fork.resource.replay_claim);
    assert_eq!(read, Ok(Redacted));
}

#[test]
fn a_claim_is_weaker_the_later_it_is_listed() {
    let claims = [
        RequestedClaimV1::Exact,
        RequestedClaimV1::ExactAuthoritativeWithRedactedViews,
        RequestedClaimV1::StructuralOnly,
        RequestedClaimV1::UnverifiableArtifactsMissing,
        RequestedClaimV1::IncompatibleProfile,
    ];
    assert_eq!(claims.map(weakness), [0, 1, 2, 3, 4]);
}

#[test]
fn each_state_has_its_served_text() {
    let states = [
        LifecycleV1::Admitted,
        LifecycleV1::Forking,
        LifecycleV1::Complete,
        LifecycleV1::Incomplete,
        LifecycleV1::Failed,
    ];
    assert_eq!(
        states.map(LifecycleV1::as_str),
        ["admitted", "forking", "complete", "incomplete", "failed"]
    );
}

#[test]
fn only_the_requester_reads_its_claim_and_only_as_its_kind() {
    let mut fixture = Fixture::fork();
    fixture.mark(MemberStateV1::Failed, None);
    let owned = fixture.query();
    let kind = CounterfactualKindV1::Fork;
    assert_eq!(fixture.locate(kind, owned), Ok(fixture.record.clone()));
    let events = must(scan_requests(&mut fixture.sources.host)).events;
    let marker = must(events.last().ok_or("no marker")).id.inner();
    let others = [
        CounterfactualReadQueryV1 {
            principal_id: Ulid::from(4_u128),
            ..owned
        },
        CounterfactualReadQueryV1 {
            actor: Ulid::from(4_u128),
            ..owned
        },
        CounterfactualReadQueryV1 {
            claim_event_id: Ulid::from(4_u128),
            ..owned
        },
        CounterfactualReadQueryV1 {
            claim_event_id: marker,
            ..owned
        },
    ];
    for query in others {
        assert_eq!(
            fixture.locate(kind, query),
            Err(CounterfactualReadErrorV1::NotFound)
        );
    }
    assert_eq!(
        fixture.read_ensemble(),
        Err(CounterfactualReadErrorV1::NotFound)
    );
    let replay = append(
        &mut fixture.sources.host,
        counterfactual_requests_timeline(),
        (
            entity(),
            REQUEST_EVENT_TYPE,
            vec![0x82, 0x64, b'R', b'R', b'Q', b'1', 0],
        ),
        None,
    );
    let query = CounterfactualReadQueryV1 {
        claim_event_id: replay.inner(),
        ..owned
    };
    assert_eq!(
        fixture.locate(kind, query),
        Err(CounterfactualReadErrorV1::NotFound)
    );
}

#[test]
fn a_store_without_claims_finds_none() {
    let mut host = fork_host(StoreConfig::Memory);
    let query = CounterfactualReadQueryV1 {
        claim_event_id: Ulid::from(4_u128),
        principal_id: Ulid::from(PRINCIPAL),
        actor: Ulid::from(ACTOR),
    };
    let timelines = CounterfactualTimelinesV1::default();
    assert_eq!(
        read_fork(&mut host, &timelines, query),
        Err(CounterfactualReadErrorV1::NotFound)
    );
}

#[test]
fn a_claim_that_does_not_decode_is_corrupt() {
    let mut fixture = Fixture::fork();
    let damaged = append(
        &mut fixture.sources.host,
        counterfactual_requests_timeline(),
        (entity(), REQUEST_EVENT_TYPE, vec![0xff]),
        None,
    );
    fixture.claim = damaged.inner();
    assert_eq!(fixture.read_fork(), Err(CounterfactualReadErrorV1::Corrupt));
}

fn assert_deleted(fixture: &mut Fixture) {
    let query = fixture.query();
    let kind = fixture.record.kind;
    assert_eq!(
        fixture.locate(kind, query),
        Err(CounterfactualReadErrorV1::Deleted)
    );
    let other = CounterfactualReadQueryV1 {
        principal_id: Ulid::from(4_u128),
        ..query
    };
    assert_eq!(
        fixture.locate(kind, other),
        Err(CounterfactualReadErrorV1::NotFound)
    );
}

#[test]
fn an_erased_parent_is_deleted() {
    let mut fixture = Fixture::fork();
    fixture.sources.host.freeze_timeline_for_test(parent());
    assert_deleted(&mut fixture);
    assert_eq!(fixture.read_fork(), Err(CounterfactualReadErrorV1::Deleted));
}

#[test]
fn an_erased_member_fork_is_deleted() {
    let mut fixture = Fixture::ensemble();
    let child = fixture.start(1);
    fixture.sources.host.freeze_timeline_for_test(child);
    assert_deleted(&mut fixture);
    assert_eq!(
        fixture.read_ensemble(),
        Err(CounterfactualReadErrorV1::Deleted)
    );
}

#[test]
fn erased_content_is_deleted() {
    let mut fixture = Fixture::fork();
    fixture.sources.host.freeze_timeline_for_test(root());
    assert_deleted(&mut fixture);
}

#[test]
fn a_claim_marked_input_deleted_is_deleted() {
    let mut fixture = Fixture::fork();
    fixture.mark(MemberStateV1::Failed, Some("input-deleted"));
    assert_deleted(&mut fixture);
}

#[test]
fn a_marker_that_agrees_with_the_results_leaves_the_derived_state() {
    let mut fixture = Fixture::fork();
    let child = fixture.start(0);
    let result = fixture.complete(0, child);
    fixture.write(&result);
    fixture.mark(MemberStateV1::Complete, None);
    let read = fixture.read_fork().map(|fork| fork.member.state);
    assert_eq!(read, Ok(LifecycleV1::Complete));

    let mut fixture = Fixture::fork();
    let result = fixture.failed(0, "consent-invalid");
    fixture.write(&result);
    fixture.mark(MemberStateV1::Failed, Some("consent-invalid"));
    let read = fixture.read_fork().map(|fork| fork.member.state);
    assert_eq!(read, Ok(LifecycleV1::Failed));
}

#[test]
fn a_marker_that_ends_a_member_without_a_result_is_corrupt() {
    for code in [None, Some("revoked"), Some("consent-invalid")] {
        let mut fixture = Fixture::fork();
        fixture.mark(MemberStateV1::Failed, code);
        assert_corrupt(fixture);
    }

    let mut fixture = Fixture::ensemble();
    let result = fixture.failed(0, "consent-invalid");
    fixture.write(&result);
    fixture.mark(MemberStateV1::Failed, Some("consent-invalid"));
    assert_corrupt(fixture);
}

#[test]
fn a_marker_that_contradicts_the_results_is_corrupt() {
    let cases = [
        (MemberStateV1::Incomplete, None),
        // No member stopped for consent.
        (MemberStateV1::Failed, Some("revoked")),
        (MemberStateV1::Failed, Some("consent-invalid")),
        (MemberStateV1::Failed, Some("quota-exceeded")),
        (MemberStateV1::Failed, Some("internal-safe-failure")),
        (MemberStateV1::Incomplete, Some("internal-safe-failure")),
        (MemberStateV1::Incomplete, Some("input-deleted")),
    ];
    for (state, code) in cases {
        let mut fixture = Fixture::fork();
        let result = fixture.failed(0, "append-conflict");
        fixture.write(&result);
        fixture.mark(state, code);
        assert_corrupt(fixture);
    }
}

#[test]
fn a_stop_for_a_revoked_consent_is_never_served() {
    // A run resumed after a consent stop can mark the claim revoked over
    // members that stopped as consent-invalid.
    let mut fixture = Fixture::fork();
    let result = fixture.failed(0, "consent-invalid");
    fixture.write(&result);
    fixture.mark(MemberStateV1::Failed, Some("revoked"));
    assert_eq!(fixture.read_fork(), Err(CounterfactualReadErrorV1::Revoked));

    let mut fixture = Fixture::fork();
    let result = fixture.failed(0, "revoked");
    fixture.write(&result);
    assert_eq!(fixture.read_fork(), Err(CounterfactualReadErrorV1::Revoked));

    let mut fixture = Fixture::ensemble();
    let child = fixture.start(1);
    let result = fixture.incomplete(1, child, "revoked");
    fixture.write(&result);
    assert_eq!(
        fixture.read_ensemble(),
        Err(CounterfactualReadErrorV1::Revoked)
    );
}

#[test]
fn a_terminal_event_before_the_claim_is_no_marker() {
    let mut fixture = Fixture::fork();
    fixture.mark(MemberStateV1::Failed, None);
    let events = must(scan_requests(&mut fixture.sources.host)).events;
    let [claim, marker] = [0, 1].map(|at| must(events.get(at).ok_or("no Event")).clone());
    let own = fixture.marker(MemberStateV1::Failed, None);
    assert_eq!(claim_marker(&events, &claim), Ok(Some(own)));
    let earlier = [marker, claim.clone()];
    assert_eq!(claim_marker(&earlier, &claim), Ok(None));
}

#[test]
fn records_of_another_claim_are_ignored() {
    let mut fixture = Fixture::fork();
    let other = EntityId::from_ulid(Ulid::from(1_u128));
    let elsewhere = EventId::from_ulid(Ulid::from(1_u128));
    fixture.plant_marker(other, vec![0xff], elsewhere);
    fixture.plant_result(other, vec![0xff], Some(elsewhere));
    let cause = Some(fixture.cause());
    append(
        &mut fixture.sources.host,
        counterfactual_requests_timeline(),
        (entity(), "other.v1", vec![0xff]),
        cause,
    );
    let expected = fixture.fork_view(view("first", LifecycleV1::Admitted));
    assert_eq!(fixture.read_fork(), Ok(expected));
}

/// A corrupt record ends the read after the claim is located, so consent is
/// still checked first.
fn assert_corrupt(mut fixture: Fixture) {
    let query = fixture.query();
    let kind = fixture.record.kind;
    assert_eq!(fixture.locate(kind, query), Ok(fixture.record.clone()));
    let corrupt = Some(CounterfactualReadErrorV1::Corrupt);
    let read = match kind {
        CounterfactualKindV1::Fork => fixture.read_fork().err(),
        CounterfactualKindV1::Ensemble => fixture.read_ensemble().err(),
    };
    assert_eq!(read, corrupt);
}

#[test]
fn a_claim_ended_by_a_corrupt_record_is_corrupt() {
    let mut fixture = Fixture::fork();
    fixture.mark(MemberStateV1::Failed, Some("internal-safe-failure"));
    assert_corrupt(fixture);
}

#[test]
fn a_marker_that_is_not_the_claims_own_is_corrupt() {
    let mut fixture = Fixture::fork();
    let cause = fixture.cause();
    fixture.plant_marker(entity(), vec![0xff], cause);
    assert_corrupt(fixture);

    let mut fixture = Fixture::fork();
    let named = TerminalMarkerV1 {
        claim_event_id: Ulid::from(1_u128),
        ..fixture.marker(MemberStateV1::Failed, None)
    };
    let cause = fixture.cause();
    fixture.plant_marker(entity(), must(named.to_payload()), cause);
    assert_corrupt(fixture);

    let mut fixture = Fixture::fork();
    let other = EntityId::from_ulid(Ulid::from(1_u128));
    let payload = must(fixture.marker(MemberStateV1::Failed, None).to_payload());
    let cause = fixture.cause();
    fixture.plant_marker(other, payload, cause);
    assert_corrupt(fixture);
}

#[test]
fn a_marker_is_bound_by_both_its_entity_and_its_claim() {
    let mut fixture = Fixture::fork();
    fixture.mark(MemberStateV1::Failed, None);
    let events = must(scan_requests(&mut fixture.sources.host)).events;
    let marker = must(events.last().ok_or("no marker")).clone();
    let other = Ulid::from(1_u128);
    let own = fixture.marker(MemberStateV1::Failed, None);
    let corrupt = Some(CounterfactualReadErrorV1::Corrupt);
    assert_eq!(bound_marker(&marker, fixture.claim, entity()), Ok(own));
    assert_eq!(bound_marker(&marker, other, entity()).err(), corrupt);
    let elsewhere = EntityId::from_ulid(other);
    assert_eq!(
        bound_marker(&marker, fixture.claim, elsewhere).err(),
        corrupt
    );
}

#[test]
fn a_second_marker_is_corrupt() {
    let mut fixture = Fixture::fork();
    let result = fixture.failed(0, "append-conflict");
    fixture.write(&result);
    fixture.mark(MemberStateV1::Failed, None);
    assert!(fixture.read_fork().is_ok());
    fixture.mark(MemberStateV1::Failed, None);
    assert_corrupt(fixture);
}

#[test]
fn a_recorded_fork_that_does_not_exist_is_corrupt() {
    let missing = TimelineId::from_ulid(Ulid::from(99_u128));
    let mut fixture = Fixture::fork();
    fixture.timelines.insert_member(fixture.claim, 0, missing);
    assert_corrupt(fixture);

    let mut fixture = Fixture::ensemble();
    fixture.timelines.insert_member(fixture.claim, 1, missing);
    assert_corrupt(fixture);
}

#[test]
fn a_result_that_names_another_fork_is_corrupt() {
    let other = TimelineId::from_ulid(Ulid::from(99_u128));
    for marked in [false, true] {
        let mut fixture = Fixture::fork();
        fixture.start(0);
        let result = fixture.complete(0, other);
        fixture.write(&result);
        if marked {
            fixture.mark(MemberStateV1::Complete, None);
        }
        assert_corrupt(fixture);

        let mut fixture = Fixture::fork();
        let result = fixture.incomplete(0, other, "append-conflict");
        fixture.write(&result);
        if marked {
            fixture.mark(MemberStateV1::Incomplete, None);
        }
        assert_corrupt(fixture);
    }
}

#[test]
fn a_frontier_of_another_plan_is_corrupt() {
    let changed = StoredContentV1::Fork(ForkContentV1 {
        plan_digest: [0x11; 32],
        ..fork_content(RequestedClaimV1::Exact)
    });
    let mut fixture = Fixture::over(StoreConfig::Memory, &changed);
    let child = fixture.start(0);
    fixture.publish(child);
    fixture.commit(child);
    assert_corrupt(fixture);
}

#[test]
fn content_that_asks_for_something_else_than_its_claim_is_corrupt() {
    let edits: [fn(&mut ClaimRecordV1); 4] = [
        |record| record.preview_id = Ulid::from(7_u128),
        |record| record.parent_cut.seq = 1,
        |record| record.horizon_ticks = 11,
        |record| record.profile_id = "deterministic-other-v1".to_owned(),
    ];
    for edit in edits {
        for content in [
            fork_of(RequestedClaimV1::Exact),
            ensemble_of(RequestedClaimV1::Exact),
        ] {
            assert_corrupt(Fixture::edited(StoreConfig::Memory, &content, edit));
        }
    }
}

#[test]
fn a_changed_ensemble_record_is_corrupt() {
    let damaged = StoredContentV1::Ensemble(EnsembleContentV1 {
        request_digest: [9; 32],
        ..ensemble_content(RequestedClaimV1::Exact)
    });
    assert_corrupt(Fixture::over(StoreConfig::Memory, &damaged));

    let replanned = StoredContentV1::Ensemble(EnsembleContentV1 {
        ensemble_plan_digest: [0x12; 32],
        ..ensemble_content(RequestedClaimV1::Exact)
    });
    assert_corrupt(Fixture::over(StoreConfig::Memory, &replanned));

    let mut content = ensemble_content(RequestedClaimV1::Exact);
    content.request.forks = vec![
        ensemble_member("calm", ConditionV1::Ordinary),
        ensemble_member("shock", ConditionV1::Ordinary),
    ];
    content.request_digest = must(content.request.request_digest());
    content.plan = planned(&content.request);
    content.ensemble_plan_digest = content.plan.digest();
    let unopposed = StoredContentV1::Ensemble(content);
    assert_corrupt(Fixture::over(StoreConfig::Memory, &unopposed));
}

#[test]
fn missing_or_changed_content_is_corrupt() {
    let content = fork_of(RequestedClaimV1::Exact);
    let missing = Fixture::edited(StoreConfig::Memory, &content, |record| {
        record.request_content_ref.event_id = Ulid::from(5_u128);
    });
    assert_corrupt(missing);
    let changed = StoredContentV1::Fork(ForkContentV1 {
        request_digest: [9; 32],
        ..fork_content(RequestedClaimV1::Exact)
    });
    assert_corrupt(Fixture::over(StoreConfig::Memory, &changed));
    let ensemble = ensemble_of(RequestedClaimV1::Exact);
    let miscounted = Fixture::edited(StoreConfig::Memory, &ensemble, |record| {
        record.member_count = 3;
    });
    assert_corrupt(miscounted);
}

#[test]
fn a_claim_without_an_actor_root_is_corrupt() {
    let content = fork_of(RequestedClaimV1::Exact);
    let fixture = Fixture::edited(StoreConfig::Memory, &content, |record| {
        let actor = Ulid::from(0x99_u128);
        record.actor_entity_id = actor;
        record.request_content_ref.timeline_id = actor_results_root(actor, 1).inner();
    });
    assert_corrupt(fixture);
}

#[test]
fn a_missing_parent_is_no_erasure() {
    let mut content = fork_content(RequestedClaimV1::Exact);
    content.request.parent_cut.timeline_id = Ulid::from(99_u128);
    content.request_digest = must(content.request.request_digest());
    let content = StoredContentV1::Fork(content);
    let mut fixture = Fixture::edited(StoreConfig::Memory, &content, |record| {
        record.parent_cut.timeline_id = Ulid::from(99_u128);
    });
    let expected = fixture.fork_view(view("first", LifecycleV1::Admitted));
    assert_eq!(fixture.read_fork(), Ok(expected));
}

#[test]
fn a_result_that_cannot_be_the_claims_is_corrupt() {
    let mut fixture = Fixture::fork();
    let cause = Some(fixture.cause());
    fixture.plant_result(entity(), vec![0xff], cause);
    assert_corrupt(fixture);

    let mut fixture = Fixture::fork();
    let result = fixture.failed(0, "append-conflict");
    fixture.write(&result);
    fixture.write(&result);
    assert_corrupt(fixture);

    let mut fixture = Fixture::fork();
    let beyond = fixture.failed(1, "append-conflict");
    fixture.write(&beyond);
    assert_corrupt(fixture);
}

#[test]
fn a_claim_under_another_mode_binding_is_corrupt() {
    let content = fork_of(RequestedClaimV1::Exact);
    let fixture = Fixture::edited(StoreConfig::Memory, &content, |record| {
        record.mode_profile_digest = [0x4c; 32];
    });
    assert_corrupt(fixture);
}

#[test]
fn a_lost_room_is_corrupt_for_a_fork_and_not_read_for_an_ensemble() {
    let content = fork_of(RequestedClaimV1::Exact);
    let fixture = Fixture::edited(StoreConfig::Memory, &content, |record| {
        record.scenario_room.provenance_digest = [9; 32];
    });
    assert_corrupt(fixture);
    let content = ensemble_of(RequestedClaimV1::Exact);
    let mut fixture = Fixture::edited(StoreConfig::Memory, &content, |record| {
        record.scenario_room.provenance_digest = [9; 32];
    });
    let read = fixture.read_ensemble().map(|ensemble| ensemble.state);
    assert_eq!(read, Ok(LifecycleV1::Admitted));
}

/// An erasure of its maker freezes a room, so its claim reads as deleted.
#[test]
fn a_frozen_room_reads_as_deleted() {
    let mut fixture = Fixture::fork();
    let room = fixture.sources.room_timeline;
    fixture.sources.host.freeze_timeline_for_test(room);
    let read = fixture.read_fork().err();
    assert_eq!(read, Some(CounterfactualReadErrorV1::Deleted));
}

#[test]
fn a_failed_read_keeps_its_cause() {
    let long = "x".repeat(200);
    let failure = Err(CounterfactualReadErrorV1::Host(
        ErasureHostErrorV1::AdapterFailure,
    ));
    let mut fixture = Fixture::fork();
    let event = (entity(), long.as_str(), vec![0]);
    let timeline = counterfactual_requests_timeline();
    append(&mut fixture.sources.host, timeline, event, None);
    assert_eq!(fixture.read_fork(), failure);

    let mut fixture = Fixture::fork();
    let event = (entity(), long.as_str(), vec![0]);
    append(&mut fixture.sources.host, root(), event, None);
    assert_eq!(fixture.read_fork(), failure);
}

/// A committed running member in a `SQLite` file that `sql` then changed.
fn read_after(sql: &str) -> Result<ForkViewV1, CounterfactualReadErrorV1> {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("read.db");
    let text = must(path.to_str().ok_or("temporary path is not UTF-8")).to_owned();
    let config = StoreConfig::Sqlite { path: text.clone() };
    let mut fixture = Fixture::over(config, &fork_of(RequestedClaimV1::Exact));
    let child = fixture.start(0);
    fixture.publish(child);
    fixture.commit(child);
    fixture.sources.host = fork_host(StoreConfig::Memory);
    let statements = format!("PRAGMA ignore_check_constraints = ON; {sql};");
    must(rusqlite::Connection::open(&path).and_then(|file| file.execute_batch(&statements)));
    fixture.sources.host = fork_host(StoreConfig::Sqlite { path: text });
    fixture.read_fork()
}

#[test]
fn a_damaged_generation_of_a_running_member_is_corrupt() {
    let statements = [
        // The Fork's own state row does not decode.
        "DROP TRIGGER counterfactual_forks_generation_monotonic;
         UPDATE counterfactual_forks SET generation = -1",
        // No receipt for the current generation.
        "UPDATE counterfactual_forks SET generation = 2",
        // The committed generation's Tick does not decode.
        "DROP TRIGGER counterfactual_generations_immutable;
         UPDATE counterfactual_generations SET first_tick = -1",
        // The frontier is gone.
        "DROP TRIGGER counterfactual_artifacts_retained;
         DELETE FROM counterfactual_artifacts",
        // The frontier does not verify.
        "DROP TRIGGER counterfactual_artifacts_immutable;
         UPDATE counterfactual_artifacts SET sealed = x'00'",
    ];
    for sql in statements {
        assert_eq!(
            read_after(sql),
            Err(CounterfactualReadErrorV1::Corrupt),
            "{sql}"
        );
    }
}

#[test]
fn a_frontier_read_that_may_pass_keeps_its_cause() {
    let sql = "DROP TRIGGER counterfactual_artifacts_immutable;
               UPDATE counterfactual_artifacts SET sealed = 7";
    let failed = CounterfactualStoreErrorV1::StorageFailure;
    assert_eq!(
        read_after(sql),
        Err(CounterfactualReadErrorV1::Store(failed))
    );
}

#[test]
fn a_damaged_mode_binding_keeps_its_cause() {
    let unavailable = GatewayModeBindingErrorV1::Unavailable;
    let cases = [
        (
            "DELETE FROM gateway_mode_commit_epochs",
            CounterfactualReadErrorV1::Corrupt,
        ),
        (
            "UPDATE gateway_mode_commit_epochs SET binding_epoch = 0",
            CounterfactualReadErrorV1::Binding(unavailable),
        ),
        (
            "UPDATE gateway_mode_binding_history SET kind = 9",
            CounterfactualReadErrorV1::Corrupt,
        ),
    ];
    for (sql, expected) in cases {
        assert_eq!(read_after(sql), Err(expected), "{sql}");
    }
}

#[test]
fn only_a_bad_binding_record_is_corrupt() {
    let unavailable = GatewayModeBindingErrorV1::Unavailable;
    assert_eq!(
        binding_error(GatewayModeBindingErrorV1::InvalidRecord),
        CounterfactualReadErrorV1::Corrupt
    );
    assert_eq!(
        binding_error(unavailable),
        CounterfactualReadErrorV1::Binding(unavailable)
    );
}

#[test]
fn shared_read_failures_keep_their_causes() {
    let host = ErasureHostErrorV1::AdapterFailure;
    let authority = ConsentAuthorityErrorV1::Busy;
    let commit = [
        (CommitErrorV1::Deleted, CounterfactualReadErrorV1::Deleted),
        (
            CommitErrorV1::Host(host),
            CounterfactualReadErrorV1::Host(host),
        ),
        (
            CommitErrorV1::Authority(authority),
            CounterfactualReadErrorV1::Authority(authority),
        ),
        (CommitErrorV1::Internal, CounterfactualReadErrorV1::Corrupt),
    ];
    for (error, expected) in commit {
        assert_eq!(CounterfactualReadErrorV1::from(error), expected);
    }
}

#[test]
fn a_room_read_keeps_the_cause_that_may_pass() {
    let authority = ConsentAuthorityErrorV1::Busy;
    let refused = RoomStoreErrorV1::Store(CoreError::ConsentAuthority(authority));
    assert_eq!(
        room_error(refused),
        CounterfactualReadErrorV1::Authority(authority)
    );
    assert_eq!(
        room_error(RoomStoreErrorV1::Store(CoreError::StoreBusy)),
        CounterfactualReadErrorV1::Host(ErasureHostErrorV1::RecoveryUnavailable)
    );
    assert_eq!(
        room_error(RoomStoreErrorV1::NotFound),
        CounterfactualReadErrorV1::Corrupt
    );
    assert_eq!(
        room_error(RoomStoreErrorV1::Deleted),
        CounterfactualReadErrorV1::Deleted
    );
    assert_eq!(
        RoomSourcesErrorV1::from(RoomStoreErrorV1::Deleted),
        RoomSourcesErrorV1::Erased
    );
}

/// Member 0 committed under an `RCF1` whose field 15 is what `provenance`
/// answers, then rebuilt as a resumed member.
fn rebuilt_over(provenance: impl FnOnce(&mut Fixture) -> [u8; 32]) -> Option<ResumeRefusalV1> {
    let mut fixture = Fixture::fork();
    let child = fixture.start(0);
    let admitted = Admitted {
        plan: plan(),
        cut: [0x42; 32],
        suffix_end_tick: u64::from(fixture.record.horizon_ticks),
        provenance: provenance(&mut fixture),
    };
    fixture.publish(child);
    let bytes = frontier_frame(&rcf1_fields(&admitted).concat(), 0);
    let command = invalidation_of(child, bytes);
    {
        let mut commands = must(fixture.sources.host.command_sender());
        let outcome = must(commands.with_counterfactual_store(child, |ports| {
            ports.commit_counterfactual_invalidation(&command)
        }));
        assert!(outcome.is_ok(), "{outcome:?}");
    }
    let claim = ClaimRefV1 {
        claim_event_id: fixture.claim,
        entity: entity(),
        record: &fixture.record,
    };
    let bindings = admission_of(installed(&fixture.sources), "price");
    let at = ForkGenerationV1 {
        fork: child,
        generation: 1,
    };
    let host = &mut fixture.sources.host;
    rebuild_committed_member_plan(host, claim, 0, at, bindings, true).err()
}

// The `Fork.provenance` digest the reads serve is not the admission digest.
#[test]
fn a_frontier_with_the_served_provenance_digest_ends_a_resume() {
    let served = rebuilt_over(|fixture| must(fixture.read_fork()).resource.provenance_digest);
    assert_eq!(served, Some(ResumeRefusalV1::Claim(ClaimEndV1::Corrupt)));
    let admitted = rebuilt_over(|fixture| admission_provenance(fixture.claim, 0));
    assert!(matches!(admitted, Some(ResumeRefusalV1::Member(_))));
}
