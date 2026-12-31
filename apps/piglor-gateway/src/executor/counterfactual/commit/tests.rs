use std::fmt::Debug;
use std::io::Write as _;
use std::time::Duration;

use pos_conformance::counterfactual::plan::{PlanExecutionProfileRefV1, PlanTrustPolicyRefV1};
use pos_conformance::{ReplayClaimV1, UnknownEdgePolicyV1};
use pos_core::{ErasureRecoveryLimitsV1, EventId};
use pos_runtime::community_plugin_host::cbor;
use pos_runtime::counterfactual::request_plan::{
    derive_interventions_v1, derive_plan_v1, InterventionOriginV1, PlanBindingsV1,
    RequestedInterventionV1,
};
use pos_store::StoreConfig;

use super::*;
use crate::executor::counterfactual::{
    host::{append_terminal_marker, scan_requests},
    quota::QuotaLimitsV1,
    records::{
        plan_id, replicate_ensemble_id, value_descriptors, ConditionV1, CounterfactualKindV1,
        EnsembleContentV1, EnsembleForkRequestV1, EnsemblePlanRecordV1, EnsembleRequestV1,
        ForkContentV1, ForkRequestV1, InterventionRequestV1, MemberStateV1, ParentCutV1,
        RequestedClaimV1, RoomRevisionRefV1, TerminalMarkerV1,
    },
};
use crate::host_timelines::actor_results_root;

mod values;

const PRINCIPAL: [u8; 16] = [0x51; 16];
const ACTOR: u128 = 0x52;
const DECISION: [u8; 32] = [0x77; 32];
const PRINCIPAL_TEXT: &str = "2HA58N2MAHA58N2MAHA58N2MAH";

fn must<T, E: Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        drop(writeln!(
            std::io::stderr().lock(),
            "fixture failure: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("{error:?}")))
    })
}

fn host_over(config: StoreConfig) -> ErasureExecutionHostV1 {
    must(ErasureExecutionHostV1::open_verified_empty(
        config,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ))
}

fn host() -> ErasureExecutionHostV1 {
    host_over(StoreConfig::Memory)
}

type During = Box<dyn Fn(&mut ErasureExecutionHostV1)>;

struct Inputs {
    answer: Result<AdmittedInputsV1, CommitErrorV1>,
    calls: u32,
    during: During,
}

impl CommitInputsV1 for Inputs {
    fn admit(
        &mut self,
        host: &mut ErasureExecutionHostV1,
        _request: &CommitRequestV1,
    ) -> Result<AdmittedInputsV1, CommitErrorV1> {
        self.calls += 1;
        (self.during)(host);
        self.answer.clone()
    }
}

fn admitted() -> AdmittedInputsV1 {
    AdmittedInputsV1 {
        bindings: PlanBindingsV1 {
            plan_id: [0; 16],
            room_id: "room-1".to_owned(),
            room_digest: [0x41; 32],
            room_max_ticks: 100,
            intervention_policy: 1,
            parent_timeline_id: [0x07; 16],
            parent_cut_seq: 9,
            parent_cut_tick: 4,
            parent_cut_digest: [0x42; 32],
            classification_bundle_digest: [0x43; 32],
            unknown_edge_policy: UnknownEdgePolicyV1::Reject,
            execution_profile: PlanExecutionProfileRefV1 {
                profile_id: "deterministic-local-v1".to_owned(),
                semantic_version: "1.0.0".to_owned(),
                profile_digest: [0x44; 32],
            },
            trust_policy: PlanTrustPolicyRefV1 {
                policy_id: "tps-1".to_owned(),
                epoch: 3,
                snapshot_digest: [0x45; 32],
            },
            plugin_composition_digest: [0x46; 32],
            scheduler_digest: [0x47; 32],
            numeric_profile_digest: [0x48; 32],
            budget_digest: [0x49; 32],
            failure_policy_digest: [0x4a; 32],
            replay_claim: ReplayClaimV1::StructuralOnly,
            exogenous_descriptors: Vec::new(),
            fixed_policy_descriptors: Vec::new(),
        },
        room: RoomRevisionRefV1 {
            room_id: Ulid::from(8_u128),
            revision: 2,
            provenance_digest: [0x4b; 32],
        },
        mode_profile_digest: [0x4c; 32],
        profile_digest: [0x44; 32],
        schema_ids: vec![vec![7], vec![7]],
    }
}

fn inputs_with(answer: Result<AdmittedInputsV1, CommitErrorV1>) -> Inputs {
    Inputs {
        answer,
        calls: 0,
        during: Box::new(|_| {}),
    }
}

fn inputs() -> Inputs {
    inputs_with(Ok(admitted()))
}

fn intervention(value_micro: i64) -> InterventionRequestV1 {
    InterventionRequestV1 {
        effective_tick: 5,
        ordinal: 0,
        target_entity_id: Ulid::from(9_u128),
        field: "price".to_owned(),
        value_micro,
        rationale: None,
    }
}

const fn cut() -> ParentCutV1 {
    ParentCutV1 {
        timeline_id: Ulid::from_bytes([0x07; 16]),
        seq: 9,
    }
}

fn fork_request(label: &str) -> ForkRequestV1 {
    ForkRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        label: label.to_owned(),
        interventions: vec![intervention(1)],
    }
}

fn member(condition: ConditionV1, value_micro: i64) -> EnsembleForkRequestV1 {
    EnsembleForkRequestV1 {
        label: "member".to_owned(),
        condition,
        interventions: vec![intervention(value_micro)],
    }
}

fn ensemble_request() -> EnsembleRequestV1 {
    EnsembleRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        forks: vec![
            member(ConditionV1::Ordinary, 1),
            member(ConditionV1::Adversarial, 2),
        ],
        measures: Vec::new(),
    }
}

fn requester(key: &str) -> RequesterV1 {
    RequesterV1 {
        principal_id: PRINCIPAL,
        actor: Ulid::from(ACTOR),
        consent_epoch: 42,
        consent_decision_digest: DECISION,
        consent_refs: ConsentRefsV1 {
            room: Ulid::from(21_u128),
            grant: Ulid::from(22_u128),
        },
        idempotency_key: key.as_bytes().to_vec(),
    }
}

fn command_of(key: &str, request: CommitRequestV1) -> CommitCommandV1 {
    CommitCommandV1 {
        requester: requester(key),
        request,
        now: Instant::now(),
    }
}

fn command(key: &str) -> CommitCommandV1 {
    command_of(key, CommitRequestV1::Fork(fork_request("first")))
}

fn limits() -> CommitLimitsV1 {
    CommitLimitsV1 {
        max_roots: 64,
        host_roots: vec![counterfactual_requests_timeline()],
        actor_root_events: 10_000,
        requests_events: 10_000,
    }
}

struct Fixture {
    host: ErasureExecutionHostV1,
    quota: CounterfactualQuotaV1,
    timelines: CounterfactualTimelinesV1,
}

impl Fixture {
    fn over(host: ErasureExecutionHostV1, limits: QuotaLimitsV1) -> Self {
        Self {
            host,
            quota: CounterfactualQuotaV1::new(limits),
            timelines: CounterfactualTimelinesV1::default(),
        }
    }

    fn new() -> Self {
        Self::over(host(), QuotaLimitsV1::SERVED)
    }

    fn run(
        &mut self,
        inputs: &mut Inputs,
        limits: &CommitLimitsV1,
        command: &CommitCommandV1,
    ) -> Result<CommittedClaimV1, CommitErrorV1> {
        let quota = Mutex::new(self.quota.clone());
        let timelines = RwLock::new(std::mem::take(&mut self.timelines));
        let state = CommitStateV1 {
            quota: &quota,
            timelines: &timelines,
        };
        let answer = commit_request(&mut self.host, inputs, &state, limits, command);
        self.quota = must(quota.into_inner());
        self.timelines = must(timelines.into_inner());
        answer
    }

    fn commit(&mut self, command: &CommitCommandV1) -> CommittedClaimV1 {
        must(self.run(&mut inputs(), &limits(), command))
    }

    fn refused(&mut self, limits: &CommitLimitsV1, command: &CommitCommandV1) -> CommitErrorV1 {
        must(
            self.run(&mut inputs(), limits, command)
                .err()
                .ok_or("committed"),
        )
    }

    fn claims(&mut self) -> Vec<Event> {
        must(scan_requests(&mut self.host)).events
    }

    fn contents(&mut self) -> Vec<Event> {
        must(actor_root(
            &mut self.host,
            actor_results_root(Ulid::from(ACTOR), 1),
        ))
        .events
    }

    fn counts(&mut self) -> (usize, usize) {
        (self.claims().len(), self.contents().len())
    }

    fn opened(&mut self) -> bool {
        must(scan_requests(&mut self.host)).recorded
    }
}

fn expected_entity(tag: u8, key: &str) -> EntityId {
    let material = [
        &[tag][..],
        &PRINCIPAL,
        &Ulid::from(ACTOR).to_bytes(),
        key.as_bytes(),
    ]
    .concat();
    let derived = blake3::derive_key("PiglorOS Gateway CounterfactualRequest v1", &material);
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&derived[..16]);
    EntityId::from_ulid(Ulid::from_bytes(bytes))
}

fn expected_plan(
    entity: EntityId,
    (index, capability): (u8, &str),
    value_micro: i64,
    request: [u8; 32],
) -> [u8; 32] {
    let requested = RequestedInterventionV1 {
        effective_tick: 5,
        ordinal: 0,
        target_schema_id: 7,
        target_entity_id: Ulid::from(9_u128).to_string(),
        target_field: "price".to_owned(),
        value_micro,
        rationale: None,
    };
    let origin = InterventionOriginV1 {
        request_entity: entity,
        member: index,
        principal_id: PRINCIPAL_TEXT.to_owned(),
        capability: capability.to_owned(),
        consent_epoch: 42,
        consent_decision_digest: DECISION,
        consent_refs: [Ulid::from(21_u128), Ulid::from(22_u128)],
    };
    let interventions = must(derive_interventions_v1(&origin, &[requested]));
    let values = [(interventions[0].value_digest, DECISION)];
    let bindings = PlanBindingsV1 {
        plan_id: plan_id(entity.inner(), index),
        exogenous_descriptors: value_descriptors(&values, request),
        ..admitted().bindings
    };
    let horizon = std::num::NonZeroU16::MIN.saturating_add(9);
    must(derive_plan_v1(bindings, horizon, interventions)).plan_digest
}

fn expected_claim(
    kind: CounterfactualKindV1,
    members: u8,
    content_event: EventId,
) -> ClaimRecordV1 {
    ClaimRecordV1 {
        kind,
        principal_id: Ulid::from_bytes(PRINCIPAL),
        actor_entity_id: Ulid::from(ACTOR),
        preview_id: Ulid::from(6_u128),
        scenario_room: admitted().room,
        parent_cut: cut(),
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        profile_digest: [0x44; 32],
        trust_policy_digest: [0x45; 32],
        consent_refs: requester("k").consent_refs,
        member_count: members,
        request_content_ref: EventRefV1 {
            timeline_id: actor_results_root(Ulid::from(ACTOR), 1).inner(),
            event_id: content_event.inner(),
        },
        mode_profile_digest: [0x4c; 32],
    }
}

fn assert_appended(
    fixture: &mut Fixture,
    committed: &CommittedClaimV1,
    entity: EntityId,
) -> EventId {
    let claims = fixture.claims();
    let contents = fixture.contents();
    assert_eq!((claims.len(), contents.len()), (1, 1));
    assert_eq!(claims[0].id.inner(), committed.claim_event_id);
    assert_eq!((claims[0].entity, contents[0].entity), (entity, entity));
    assert_eq!(contents[0].event_type.as_str(), CONTENT_EVENT_TYPE);
    assert_eq!(claims[0].causation_id, None);
    assert_eq!(
        claims[0].payload.as_slice(),
        must(committed.claim.to_payload()).as_slice()
    );
    assert_eq!(
        contents[0].payload.as_slice(),
        must(committed.content.to_payload()).as_slice()
    );
    contents[0].id
}

fn assert_fork_commit(mut fixture: Fixture) {
    let command = command("key");
    let committed = fixture.commit(&command);
    let entity = expected_entity(0x01, "key");
    let content_id = assert_appended(&mut fixture, &committed, entity);
    let request = fork_request("first");
    let digest = must(request.request_digest());
    let content = ForkContentV1 {
        plan_digest: expected_plan(entity, (0, "fork.create"), 1, digest),
        request,
        request_digest: digest,
        consent_epoch: 42,
        consent_decision_digest: DECISION,
        replay_claim: RequestedClaimV1::StructuralOnly,
    };
    assert_eq!(committed.content, StoredContentV1::Fork(content));
    assert_eq!(
        committed.claim,
        expected_claim(CounterfactualKindV1::Fork, 1, content_id)
    );
    assert!(!committed.retried);
    let root = actor_results_root(Ulid::from(ACTOR), 1);
    assert!(fixture.timelines.contains(root));
    let mut quota = CounterfactualQuotaV1::new(QuotaLimitsV1::SERVED);
    let principal = Ulid::from_bytes(PRINCIPAL);
    quota.admit_claim(
        committed.claim_event_id,
        principal,
        Ulid::from(ACTOR),
        1,
        command.now,
    );
    assert_eq!(fixture.quota, quota);
}

#[test]
fn a_fork_commit_appends_the_content_and_then_the_claim() {
    assert_fork_commit(Fixture::new());
}

#[test]
fn a_fork_commit_over_sqlite_appends_the_same_records() {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("store.db").display().to_string();
    let host = host_over(StoreConfig::Sqlite { path });
    assert_fork_commit(Fixture::over(host, QuotaLimitsV1::SERVED));
}

#[test]
fn an_ensemble_commit_plans_every_member_in_order() {
    let mut fixture = Fixture::new();
    let request = ensemble_request();
    let command = command_of("key", CommitRequestV1::Ensemble(request.clone()));
    let committed = fixture.commit(&command);
    let entity = expected_entity(0x02, "key");
    let content_id = assert_appended(&mut fixture, &committed, entity);
    let digest = must(request.request_digest());
    let plans = vec![
        expected_plan(entity, (0, "ensemble.create"), 1, digest),
        expected_plan(entity, (1, "ensemble.create"), 2, digest),
    ];
    let plan =
        EnsemblePlanRecordV1::launch(&request, replicate_ensemble_id(entity.inner()), &plans);
    let content = EnsembleContentV1 {
        request,
        request_digest: digest,
        ensemble_plan_digest: plan.digest(),
        plan,
        consent_epoch: 42,
        consent_decision_digest: DECISION,
        replay_claim: RequestedClaimV1::StructuralOnly,
    };
    assert_eq!(committed.content, StoredContentV1::Ensemble(content));
    assert_eq!(
        committed.claim,
        expected_claim(CounterfactualKindV1::Ensemble, 2, content_id)
    );
}

#[test]
fn an_exact_retry_answers_the_claim_without_admitting_again() {
    let mut fixture = Fixture::new();
    let command = command("key");
    let first = fixture.commit(&command);
    let mut unused = inputs_with(Err(CommitErrorV1::NotFound));
    let retry = must(fixture.run(&mut unused, &limits(), &command));
    let expected = CommittedClaimV1 {
        retried: true,
        ..first
    };
    assert_eq!(retry, expected);
    assert_eq!(unused.calls, 0);
    assert_eq!(fixture.counts(), (1, 1));
}

#[test]
fn another_body_under_the_same_key_conflicts() {
    let mut fixture = Fixture::new();
    fixture.commit(&command("key"));
    let other = command_of("key", CommitRequestV1::Fork(fork_request("second")));
    assert_eq!(
        fixture.refused(&limits(), &other),
        CommitErrorV1::IdempotencyConflict
    );
    assert_eq!(fixture.counts(), (1, 1));
}

#[test]
fn another_key_reuses_the_root_without_a_root_slot() {
    let mut fixture = Fixture::new();
    fixture.commit(&command("key"));
    let full = CommitLimitsV1 {
        max_roots: 0,
        ..limits()
    };
    must(fixture.run(&mut inputs(), &full, &command("other")));
    assert_eq!(fixture.counts(), (2, 2));
}

fn without_claim() -> Fixture {
    let mut fixture = Fixture::new();
    let no_claim_room = CommitLimitsV1 {
        requests_events: 0,
        ..limits()
    };
    assert_eq!(
        fixture.refused(&no_claim_room, &command("key")),
        CommitErrorV1::Internal
    );
    assert_eq!(fixture.counts(), (0, 1));
    fixture
}

#[test]
fn a_retry_after_a_lost_claim_reuses_the_content_event() {
    let mut fixture = without_claim();
    let content = fixture.contents()[0].id;
    let committed = fixture.commit(&command("key"));
    assert_eq!(
        committed.claim.request_content_ref.event_id,
        content.inner()
    );
    assert_eq!(fixture.counts(), (1, 1));
}

#[test]
fn a_retry_that_builds_another_plan_appends_a_new_content_event() {
    let mut fixture = without_claim();
    let orphan = fixture.contents()[0].id;
    let mut changed = admitted();
    changed.bindings.budget_digest = [0x50; 32];
    let committed = must(fixture.run(&mut inputs_with(Ok(changed)), &limits(), &command("key")));
    let contents = fixture.contents();
    assert_eq!(contents.len(), 2);
    assert_ne!(contents[1].id, orphan);
    assert_eq!(
        committed.claim.request_content_ref.event_id,
        contents[1].id.inner()
    );
}

fn assert_nothing_opened(
    mut fixture: Fixture,
    inputs: &mut Inputs,
    limits: &CommitLimitsV1,
    expected: CommitErrorV1,
) {
    let answer = fixture.run(inputs, limits, &command("key"));
    assert_eq!(answer, Err(expected));
    assert!(!fixture.opened());
    assert_eq!(fixture.contents(), Vec::new());
    assert_eq!(fixture.timelines, CounterfactualTimelinesV1::default());
}

#[test]
fn an_admission_refusal_opens_nothing() {
    assert_nothing_opened(
        Fixture::new(),
        &mut inputs_with(Err(CommitErrorV1::NotFound)),
        &limits(),
        CommitErrorV1::NotFound,
    );
}

type Change = fn(&mut PlanBindingsV1);

fn admitted_with(change: Change) -> Inputs {
    let mut answer = admitted();
    change(&mut answer.bindings);
    inputs_with(Ok(answer))
}

#[test]
fn a_room_or_binding_cause_keeps_its_answer_and_opens_nothing() {
    let cases: [(Change, CommitErrorV1); 4] = [
        (|b| b.intervention_policy = 0, CommitErrorV1::Rejected),
        (|b| b.intervention_policy = 3, CommitErrorV1::Rejected),
        (|b| b.room_max_ticks = 13, CommitErrorV1::Rejected),
        (|b| b.room_id = String::new(), CommitErrorV1::Internal),
    ];
    for (change, expected) in cases {
        assert_nothing_opened(
            Fixture::new(),
            &mut admitted_with(change),
            &limits(),
            expected,
        );
    }
}

fn command_at(effective_tick: u64, ordinal: u16) -> CommitCommandV1 {
    let mut request = fork_request("first");
    request.interventions = vec![InterventionRequestV1 {
        effective_tick,
        ordinal,
        ..intervention(1)
    }];
    command_of("key", CommitRequestV1::Fork(request))
}

#[test]
fn a_c1_control_character_in_a_rationale_is_rejected() {
    for rationale in ["\u{80}", "why\u{9f}"] {
        let mut request = fork_request("first");
        request.interventions[0].rationale = Some(rationale.to_owned());
        let command = command_of("key", CommitRequestV1::Fork(request));
        assert_eq!(
            Fixture::new().refused(&limits(), &command),
            CommitErrorV1::Rejected
        );
    }
}

#[test]
fn a_fresh_request_outside_its_bounds_is_rejected_and_opens_nothing() {
    let mut request = fork_request("first");
    request.horizon_ticks = 0;
    let command = command_of("key", CommitRequestV1::Fork(request));
    let mut fixture = Fixture::new();
    assert_eq!(
        fixture.refused(&limits(), &command),
        CommitErrorV1::Rejected
    );
    assert!(!fixture.opened());
}

#[test]
fn the_horizon_tick_itself_does_not_excuse_a_bad_binding() {
    let answer = Fixture::new().run(
        &mut admitted_with(|b| b.room_id = String::new()),
        &limits(),
        &command_at(14, 0),
    );
    assert_eq!(answer, Err(CommitErrorV1::Internal));
}

#[test]
fn a_tick_or_ordinal_the_request_got_wrong_is_rejected() {
    for (effective_tick, ordinal) in [(4, 0), (15, 0), (5, 1)] {
        let command = command_at(effective_tick, ordinal);
        assert_eq!(
            Fixture::new().refused(&limits(), &command),
            CommitErrorV1::Rejected
        );
    }
}

fn cbor_bytes(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    cbor::text(&mut bytes, text);
    bytes
}

#[test]
fn the_principal_and_capability_texts_match_the_vectors() {
    let principal = must(Ulid::from_string("01ARZ3NDEKTSV4RRFFQ69G5FAV")).to_bytes();
    let cases: [(CounterfactualKindV1, &[u8]); 2] = [
        (CounterfactualKindV1::Fork, b"\x6bfork.create"),
        (CounterfactualKindV1::Ensemble, b"\x6fensemble.create"),
    ];
    for (kind, capability) in cases {
        let pinned = pinned_authority(kind, principal, 42, DECISION);
        assert_eq!(
            cbor_bytes(&pinned.principal_id),
            b"\x78\x1a01ARZ3NDEKTSV4RRFFQ69G5FAV"
        );
        assert_eq!(cbor_bytes(&pinned.capability), capability);
        assert_eq!(pinned.consent_epoch, 42);
        assert_eq!(pinned.consent_decision_digest, DECISION);
    }
}

#[test]
fn schemas_that_miss_a_member_or_an_intervention_are_internal() {
    for schema_ids in [Vec::new(), vec![Vec::new()]] {
        let answer = AdmittedInputsV1 {
            schema_ids,
            ..admitted()
        };
        assert_nothing_opened(
            Fixture::new(),
            &mut inputs_with(Ok(answer)),
            &limits(),
            CommitErrorV1::Internal,
        );
    }
}

#[test]
fn a_running_quota_refusal_opens_nothing() {
    let none_running = QuotaLimitsV1 {
        running: 0,
        ..QuotaLimitsV1::SERVED
    };
    assert_nothing_opened(
        Fixture::over(host(), none_running),
        &mut inputs(),
        &limits(),
        CommitErrorV1::Quota(QuotaRefusalV1::Running),
    );
}

#[test]
fn an_absent_root_needs_a_root_slot() {
    let full = CommitLimitsV1 {
        max_roots: 0,
        ..limits()
    };
    assert_nothing_opened(
        Fixture::new(),
        &mut inputs(),
        &full,
        CommitErrorV1::Quota(QuotaRefusalV1::RootTimelines),
    );
}

#[test]
fn the_actor_root_needs_room_for_the_content_and_every_result() {
    let tight = CommitLimitsV1 {
        actor_root_events: 1,
        ..limits()
    };
    assert_nothing_opened(
        Fixture::new(),
        &mut inputs(),
        &tight,
        CommitErrorV1::Quota(QuotaRefusalV1::ActorRoot),
    );
}

#[test]
fn a_request_too_large_for_one_content_event_is_refused() {
    let mut request = ensemble_request();
    for fork in &mut request.forks {
        fork.interventions = vec![intervention(1); 1_024];
    }
    request.forks = vec![request.forks[0].clone(); 16];
    let command = command_of("key", CommitRequestV1::Ensemble(request));
    assert_eq!(
        Fixture::new().refused(&limits(), &command),
        CommitErrorV1::Record(RecordErrorV1::TooLarge)
    );
}

fn append_claim_event(fixture: &mut Fixture, payload: Vec<u8>) {
    must(open_requests_timeline(&mut fixture.host));
    must(append(
        &mut fixture.host,
        counterfactual_requests_timeline(),
        (expected_entity(0x01, "key"), REQUEST_EVENT_TYPE, payload),
        10,
    ));
}

#[test]
fn a_corrupt_claim_under_the_key_is_internal() {
    let mut fixture = Fixture::new();
    append_claim_event(&mut fixture, vec![0xff]);
    assert_eq!(
        fixture.refused(&limits(), &command("key")),
        CommitErrorV1::Internal
    );
}

fn forged_claim(content_timeline: Option<Ulid>) -> CommitErrorV1 {
    let mut fixture = Fixture::new();
    fixture.commit(&command("other"));
    let mut claim = expected_claim(
        CounterfactualKindV1::Fork,
        1,
        EventId::from_ulid(Ulid::from(1_u128)),
    );
    let reference = &mut claim.request_content_ref;
    reference.timeline_id = content_timeline.unwrap_or(reference.timeline_id);
    append_claim_event(&mut fixture, must(claim.to_payload()));
    fixture.refused(&limits(), &command("key"))
}

#[test]
fn a_claim_that_names_no_content_event_is_internal() {
    assert_eq!(forged_claim(None), CommitErrorV1::Internal);
}

#[test]
fn a_claim_that_names_another_timeline_is_corrupt() {
    assert_eq!(
        forged_claim(Some(Ulid::from(1_u128))),
        CommitErrorV1::Internal
    );
}

/// A claim under "key" that names the intact content record of the claim under "other".
fn retry_of_anothers_content(mut fixture: Fixture) {
    let other = fixture.commit(&command("other"));
    append_claim_event(&mut fixture, must(other.claim.to_payload()));
    assert_eq!(
        fixture.refused(&limits(), &command("key")),
        CommitErrorV1::Internal
    );
    assert_eq!(fixture.counts(), (2, 1));
}

#[test]
fn a_claim_that_names_the_content_of_another_claim_is_internal() {
    retry_of_anothers_content(Fixture::new());
}

#[test]
fn a_claim_that_names_the_content_of_another_claim_is_internal_over_sqlite() {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("store.db").display().to_string();
    let host = host_over(StoreConfig::Sqlite { path });
    retry_of_anothers_content(Fixture::over(host, QuotaLimitsV1::SERVED));
}

/// A claim whose content reference names an intact record under another Event type.
#[test]
fn a_claim_that_names_an_event_of_another_type_is_internal() {
    let mut fixture = Fixture::new();
    let committed = fixture.commit(&command("other"));
    let entity = expected_entity(0x01, "key");
    let root = actor_results_root(Ulid::from(ACTOR), 1);
    let payload = must(committed.content.to_payload());
    let mut claim = committed.claim;
    claim.request_content_ref.event_id = must(append(
        &mut fixture.host,
        root,
        (entity, "other.v1", payload),
        10,
    ));
    append_claim_event(&mut fixture, must(claim.to_payload()));
    assert_eq!(
        fixture.refused(&limits(), &command("key")),
        CommitErrorV1::Internal
    );
}

#[test]
fn a_commit_writes_to_the_results_root_of_the_current_key_epoch() {
    let mut fixture = Fixture::new();
    let person = EntityId::from_ulid(Ulid::from(ACTOR));
    must(fixture.host.assign_test_person_key(person));
    let first = fixture.commit(&command("first"));
    let old = actor_results_root(Ulid::from(ACTOR), 1);
    assert_eq!(first.claim.request_content_ref.timeline_id, old.inner());
    fixture.host.freeze_timeline_for_test(old);
    must(fixture.host.destroy_test_person_key(person));
    must(fixture.host.renew_test_person_key(person));
    let second = fixture.commit(&command("second"));
    let current = actor_results_root(Ulid::from(ACTOR), 2);
    assert_eq!(
        second.claim.request_content_ref.timeline_id,
        current.inner()
    );
    assert!(fixture.timelines.contains(current));
    // The retry of the earlier claim reads the root that the claim names.
    assert_eq!(
        fixture.refused(&limits(), &command("first")),
        CommitErrorV1::Deleted
    );
}

#[test]
fn a_retry_of_a_frozen_content_event_is_deleted() {
    let mut fixture = Fixture::new();
    fixture.commit(&command("key"));
    fixture
        .host
        .freeze_timeline_for_test(actor_results_root(Ulid::from(ACTOR), 1));
    assert_eq!(
        fixture.refused(&limits(), &command("key")),
        CommitErrorV1::Deleted
    );
}

#[test]
fn an_ensemble_retry_answers_the_claim_and_another_body_conflicts() {
    let mut fixture = Fixture::new();
    let ensemble = command_of("key", CommitRequestV1::Ensemble(ensemble_request()));
    let first = fixture.commit(&ensemble);
    let retry = fixture.commit(&ensemble);
    let expected = CommittedClaimV1 {
        retried: true,
        ..first
    };
    assert_eq!(retry, expected);
    let mut changed = ensemble_request();
    changed.forks.reverse();
    let other = command_of("key", CommitRequestV1::Ensemble(changed));
    assert_eq!(
        fixture.refused(&limits(), &other),
        CommitErrorV1::IdempotencyConflict
    );
    assert_eq!(fixture.counts(), (1, 1));
}

fn retried_with_empty_ledger(marked: bool) {
    let mut fixture = Fixture::new();
    let command = command("key");
    let committed = fixture.commit(&command);
    if marked {
        end_claim(&mut fixture, committed.claim_event_id);
    }
    fixture.quota = CounterfactualQuotaV1::new(QuotaLimitsV1::SERVED);
    fixture.commit(&command);
    let mut expected = CounterfactualQuotaV1::new(QuotaLimitsV1::SERVED);
    expected.admit_claim(
        committed.claim_event_id,
        Ulid::from_bytes(PRINCIPAL),
        Ulid::from(ACTOR),
        1,
        command.now,
    );
    if marked {
        expected.claim_ended(committed.claim_event_id);
    }
    assert_eq!(fixture.quota, expected);
}

fn end_claim(fixture: &mut Fixture, claim_event_id: Ulid) {
    let marker = TerminalMarkerV1 {
        claim_event_id,
        state: MemberStateV1::Failed,
        code: None,
    };
    must(append_terminal_marker(&mut fixture.host, &marker, 10));
}

#[test]
fn a_retry_counts_a_claim_the_ledger_missed() {
    retried_with_empty_ledger(false);
    retried_with_empty_ledger(true);
}

#[test]
fn a_full_window_and_a_full_host_timeline_open_nothing() {
    let cases = [
        (
            QuotaLimitsV1 {
                per_minute: 0,
                ..QuotaLimitsV1::SERVED
            },
            QuotaRefusalV1::PerMinute {
                retry_after: Duration::from_mins(1),
            },
        ),
        (
            QuotaLimitsV1 {
                requests: 0,
                ..QuotaLimitsV1::SERVED
            },
            QuotaRefusalV1::HostCeiling,
        ),
    ];
    for (quota, refusal) in cases {
        assert_nothing_opened(
            Fixture::over(host(), quota),
            &mut inputs(),
            &limits(),
            CommitErrorV1::Quota(refusal),
        );
    }
}

#[test]
fn a_content_record_of_another_kind_is_corrupt() {
    let mut fixture = Fixture::new();
    let committed = fixture.commit(&command("key"));
    let payload = must(committed.content.to_payload());
    assert_eq!(
        StoredContentV1::from_payload(CounterfactualKindV1::Ensemble, &payload),
        Err(RecordErrorV1::Corrupt)
    );
    assert_eq!(
        StoredContentV1::from_payload(CounterfactualKindV1::Fork, &payload),
        Ok(committed.content)
    );
}

#[test]
fn a_frozen_timeline_reads_as_deleted() {
    let frozen = ErasureHostErrorV1::AccessFrozen;
    for error in [
        RequestsErrorV1::Host(frozen),
        RequestsErrorV1::Read(ConsentSnapshotReadErrorV1::Host(frozen)),
        RequestsErrorV1::Read(ConsentSnapshotReadErrorV1::Read(frozen)),
    ] {
        assert_eq!(CommitErrorV1::from(error), CommitErrorV1::Deleted);
    }
}

#[test]
fn other_store_refusals_keep_their_cause() {
    let failed = ErasureHostErrorV1::AdapterFailure;
    assert_eq!(CommitErrorV1::from(failed), CommitErrorV1::Host(failed));
    let quarantined = ConsentAuthorityErrorV1::Quarantined;
    assert_eq!(
        CommitErrorV1::from(ConsentSnapshotReadErrorV1::<ErasureHostErrorV1>::Authority(
            quarantined
        )),
        CommitErrorV1::Authority(quarantined)
    );
    assert_eq!(
        CommitErrorV1::from(RequestsErrorV1::Full),
        CommitErrorV1::Internal
    );
}

#[test]
fn every_replay_claim_keeps_its_name_in_the_content() {
    let claims = [
        (ReplayClaimV1::Exact, RequestedClaimV1::Exact),
        (
            ReplayClaimV1::ExactAuthoritativeWithRedactedViews,
            RequestedClaimV1::ExactAuthoritativeWithRedactedViews,
        ),
        (
            ReplayClaimV1::StructuralOnly,
            RequestedClaimV1::StructuralOnly,
        ),
        (
            ReplayClaimV1::UnverifiableArtifactsMissing,
            RequestedClaimV1::UnverifiableArtifactsMissing,
        ),
        (
            ReplayClaimV1::IncompatibleProfile,
            RequestedClaimV1::IncompatibleProfile,
        ),
    ];
    let request = CommitRequestV1::Fork(fork_request("first"));
    for (claim, expected) in claims {
        assert_eq!(content_claim(&request, claim), expected);
    }
}

fn content_claim(request: &CommitRequestV1, claim: ReplayClaimV1) -> RequestedClaimV1 {
    let mut answer = admitted();
    answer.bindings.replay_claim = claim;
    let entity = expected_entity(0x01, "key");
    let content = must(build_content(request, &requester("key"), &answer, entity));
    let payload = must(content.to_payload());
    must(ForkContentV1::from_payload(&payload)).replay_claim
}

/// Inputs whose admission also damages the host, so a later step fails.
fn sabotaged(during: During) -> Inputs {
    Inputs { during, ..inputs() }
}

fn frozen_after_a_commit(timeline: TimelineId, key: &str) -> CommitErrorV1 {
    let mut fixture = Fixture::new();
    fixture.commit(&command("first"));
    fixture.host.freeze_timeline_for_test(timeline);
    fixture.refused(&limits(), &command(key))
}

#[test]
fn a_frozen_requests_timeline_or_actor_root_is_deleted() {
    for timeline in [
        counterfactual_requests_timeline(),
        actor_results_root(Ulid::from(ACTOR), 1),
    ] {
        assert_eq!(
            frozen_after_a_commit(timeline, "second"),
            CommitErrorV1::Deleted
        );
    }
}

/// Make the store refuse a claim once the requests Timeline holds an Event.
fn refuse_later_claim_inserts(path: &str) {
    let connection = must(rusqlite::Connection::open(path));
    let requests = counterfactual_requests_timeline();
    let trigger = format!(
        "CREATE TRIGGER refuse_claim BEFORE INSERT ON events \
         WHEN NEW.timeline_id = '{requests}' \
         AND EXISTS (SELECT 1 FROM events WHERE timeline_id = '{requests}') \
         BEGIN SELECT RAISE(ABORT, 'refused'); END;"
    );
    must(connection.execute_batch(&trigger));
}

#[test]
fn a_claim_append_the_store_refuses_fails_after_the_content_event() {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("store.db").display().to_string();
    let config = StoreConfig::Sqlite { path: path.clone() };
    // The trigger goes in before the committing host takes its store baseline.
    drop(host_over(config.clone()));
    refuse_later_claim_inserts(&path);
    let mut fixture = Fixture::over(host_over(config), QuotaLimitsV1::SERVED);
    fixture.commit(&command("first"));
    let answer = fixture.run(&mut inputs(), &limits(), &command("second"));
    let refused = CommitErrorV1::Host(ErasureHostErrorV1::AdapterFailure);
    assert_eq!(answer, Err(refused));
    assert_eq!(fixture.counts(), (1, 2));
}

#[test]
fn a_store_that_refuses_to_open_the_requests_timeline_fails_the_commit() {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("store.db").display().to_string();
    let host = host_over(StoreConfig::Sqlite { path: path.clone() });
    let mut fixture = Fixture::over(host, QuotaLimitsV1::SERVED);
    let mut inputs = sabotaged(Box::new(move |host| {
        *host = must(ErasureExecutionHostV1::open_read_only_verified_empty(
            &path,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        ));
    }));
    let answer = fixture.run(&mut inputs, &limits(), &command("key"));
    let refused = CommitErrorV1::Host(ErasureHostErrorV1::AdapterFailure);
    assert_eq!(answer, Err(refused));
}

#[test]
fn a_retry_with_a_request_outside_its_bounds_is_refused() {
    let mut fixture = Fixture::new();
    fixture.commit(&command("key"));
    let mut request = fork_request("first");
    request.horizon_ticks = 0;
    let retry = command_of("key", CommitRequestV1::Fork(request));
    assert_eq!(
        fixture.refused(&limits(), &retry),
        CommitErrorV1::Record(RecordErrorV1::OutOfBounds)
    );
}

#[test]
fn a_bad_member_of_an_ensemble_is_rejected() {
    let mut request = ensemble_request();
    request.forks[1].interventions[0].effective_tick = 4;
    let command = command_of("key", CommitRequestV1::Ensemble(request));
    assert_eq!(
        Fixture::new().refused(&limits(), &command),
        CommitErrorV1::Rejected
    );
}

#[test]
fn a_claim_the_record_cannot_hold_is_refused() {
    let mut answer = admitted();
    answer.room.revision = 0;
    assert_nothing_opened(
        Fixture::new(),
        &mut inputs_with(Ok(answer)),
        &limits(),
        CommitErrorV1::Record(RecordErrorV1::OutOfBounds),
    );
}

/// An ensemble whose request array fits one Event but whose content record does not.
fn request_that_fills_the_content_event() -> EnsembleRequestV1 {
    let mut request = ensemble_request();
    for fork in &mut request.forks {
        fork.interventions = (0..1_024).map(numbered_intervention).collect();
    }
    let bare = must(request.to_bytes()).len();
    // Each 128-byte rationale adds 129 bytes to the one-byte null it replaces.
    let rationales = (262_100 - bare) / 129;
    request
        .forks
        .iter_mut()
        .flat_map(|fork| fork.interventions.iter_mut())
        .take(rationales)
        .for_each(|item| item.rationale = Some("r".repeat(128)));
    request
}

fn numbered_intervention(ordinal: u16) -> InterventionRequestV1 {
    InterventionRequestV1 {
        ordinal,
        ..intervention(1)
    }
}

#[test]
fn a_content_record_too_large_for_its_event_is_refused() {
    let mut answer = admitted();
    answer.schema_ids = vec![vec![7; 1_024]; 2];
    let request = CommitRequestV1::Ensemble(request_that_fills_the_content_event());
    let command = command_of("key", request);
    let mut fixture = Fixture::new();
    let result = fixture.run(&mut inputs_with(Ok(answer)), &limits(), &command);
    assert_eq!(result, Err(CommitErrorV1::Record(RecordErrorV1::TooLarge)));
    assert!(!fixture.opened());
    assert_eq!(fixture.contents(), Vec::new());
}

#[test]
fn an_actor_root_holding_every_reserved_type_still_commits() {
    let mut fixture = Fixture::new();
    fixture.commit(&command("first"));
    let root = actor_results_root(Ulid::from(ACTOR), 1);
    let entity = expected_entity(0x01, "elsewhere");
    for event_type in [
        "gateway.counterfactual.request-content.v1",
        "gateway.counterfactual.result.v1",
        "gateway.counterfactual.ensemble-result.v1",
        "gateway.counterfactual.reissue-dispatch.v1",
    ] {
        must(append(
            &mut fixture.host,
            root,
            (entity, event_type, vec![0]),
            10_000,
        ));
    }
    fixture.commit(&command("second"));
    assert_eq!(fixture.counts(), (2, 6));
}
