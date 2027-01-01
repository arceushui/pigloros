use std::fmt::Debug;
use std::io::Write as _;

use pos_conformance::counterfactual::claim::CounterfactualClaimV1;
use pos_core::{
    counterfactual_requests_timeline, ConsentAuthorityErrorV1, ErasureRecoveryLimitsV1,
};
use pos_store::StoreConfig;

use super::*;
use crate::executor::counterfactual::{
    commit::{ACTOR_ROOT_NAME, CONTENT_EVENT_TYPE},
    host::{open_requests_timeline, scan_requests, REQUEST_EVENT_TYPE, TERMINAL_EVENT_TYPE},
    records::{
        replicate_ensemble_id, ConsentRefsV1, CounterfactualKindV1, EnsembleRefV1,
        EnsembleResultRecordV1, EventRefV1, FailureV1, ForkContentV1, ForkRequestV1,
        InterventionRequestV1, MeasuresOutcomeV1, MemberLabelsV1, MemberStateV1, ParentCutV1,
        PeopleAfterCutV1, ReplayTierV1, RequestedClaimV1, ResultConditionV1, ResultMemberV1,
        RoomRevisionRefV1, StopReasonV1,
    },
};
use crate::host_timelines::actor_results_root;

const ROOMY: u64 = 10_000;
const ACTOR: u128 = 0x52;
const PARENT: u128 = 0x07;
const ENTITY: u128 = 0x0e;

fn must<T, E: Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        drop(writeln!(
            std::io::stderr().lock(),
            "fixture failure: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("{error:?}")))
    })
}

fn parent() -> TimelineId {
    TimelineId::from_ulid(Ulid::from(PARENT))
}

fn entity() -> EntityId {
    EntityId::from_ulid(Ulid::from(ENTITY))
}

fn root() -> TimelineId {
    actor_results_root(Ulid::from(ACTOR), 1)
}

fn content() -> ForkContentV1 {
    let request = ForkRequestV1 {
        preview_id: Ulid::from(6_u128),
        parent_cut: ParentCutV1 {
            timeline_id: Ulid::from(PARENT),
            seq: 9,
        },
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        label: "first".to_owned(),
        interventions: vec![InterventionRequestV1 {
            effective_tick: 5,
            ordinal: 0,
            target_entity_id: Ulid::from(9_u128),
            field: "price".to_owned(),
            value_micro: 1,
            rationale: None,
        }],
    };
    ForkContentV1 {
        request_digest: must(request.request_digest()),
        request,
        plan_digest: [0x11; 32],
        consent_epoch: 42,
        consent_decision_digest: [0x77; 32],
        replay_claim: RequestedClaimV1::StructuralOnly,
    }
}

fn record(content_event: EventId) -> ClaimRecordV1 {
    ClaimRecordV1 {
        kind: CounterfactualKindV1::Fork,
        principal_id: Ulid::from(3_u128),
        actor_entity_id: Ulid::from(ACTOR),
        preview_id: Ulid::from(6_u128),
        scenario_room: RoomRevisionRefV1 {
            room_id: Ulid::from(8_u128),
            revision: 2,
            provenance_digest: [0x4b; 32],
        },
        parent_cut: content().request.parent_cut,
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        profile_digest: [0x44; 32],
        trust_policy_digest: [0x45; 32],
        consent_refs: ConsentRefsV1 {
            room: Ulid::from(21_u128),
            grant: Ulid::from(22_u128),
        },
        member_count: 1,
        request_content_ref: EventRefV1 {
            timeline_id: root().inner(),
            event_id: content_event.inner(),
        },
        mode_profile_digest: [0x4c; 32],
    }
}

fn append_event(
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

fn open_roots(host: &mut ErasureExecutionHostV1) {
    must(open_requests_timeline(host));
    let mut commands = must(host.command_sender());
    must(commands.create_owned_root_with_id(
        root(),
        ACTOR_ROOT_NAME,
        EntityId::from_ulid(Ulid::from(ACTOR)),
    ));
}

/// A host holding one claim with its content Event, and its parent when asked.
struct Fixture {
    host: ErasureExecutionHostV1,
    claim: Ulid,
    record: ClaimRecordV1,
}

impl Fixture {
    fn over(config: StoreConfig) -> Self {
        let mut host = must(ErasureExecutionHostV1::open_verified_empty(
            config,
            ErasureRecoveryLimitsV1::compiled_maximum(),
        ));
        open_roots(&mut host);
        let payload = must(content().to_payload());
        let content_event = append_event(
            &mut host,
            root(),
            (entity(), CONTENT_EVENT_TYPE, payload),
            None,
        );
        let record = record(content_event);
        let claim = append_event(
            &mut host,
            counterfactual_requests_timeline(),
            (entity(), REQUEST_EVENT_TYPE, must(record.to_payload())),
            None,
        );
        Self {
            host,
            claim: claim.inner(),
            record,
        }
    }

    fn new() -> Self {
        Self::over(StoreConfig::Memory)
    }

    fn open_parent(&mut self) {
        let mut commands = must(self.host.command_sender());
        must(commands.open_root_timeline(parent(), "parent"));
    }

    fn inputs(&mut self, parent: ParentCheckV1) -> Result<ClaimInputV1, WriteRefusalV1> {
        let claim = ClaimRefV1 {
            claim_event_id: self.claim,
            entity: entity(),
            record: &self.record,
        };
        read_claim_inputs(&mut self.host, claim, parent)
    }

    fn results(&mut self) -> Result<Vec<MemberResultV1>, WriteRefusalV1> {
        let claim = ClaimRefV1 {
            claim_event_id: self.claim,
            entity: entity(),
            record: &self.record,
        };
        read_member_results(&mut self.host, claim)
    }

    fn append(&mut self, result: &MemberResultV1, max: u64) -> Result<bool, WriteRefusalV1> {
        let claim = ClaimRefV1 {
            claim_event_id: self.claim,
            entity: entity(),
            record: &self.record,
        };
        append_member_result(&mut self.host, claim, result, max)
    }

    fn result(&self, member: u8) -> MemberResultV1 {
        MemberResultV1 {
            claim_event_id: self.claim,
            member,
            state: MemberStateV1::Failed,
            timeline_id: None,
            fork_generation: None,
            committed_through_tick: None,
            suffix_digest: None,
            cfr1_digest: None,
            failure: Some(FailureV1 {
                code: "revoked".to_owned(),
                retryable: false,
            }),
            fork_provenance: None,
            labels: MemberLabelsV1::default(),
            ensemble: None,
        }
    }

    fn plant(&mut self, entity: EntityId, payload: Vec<u8>, cause: Option<EventId>) {
        append_event(
            &mut self.host,
            root(),
            (entity, RESULT_EVENT_TYPE, payload),
            cause,
        );
    }

    fn cause(&self) -> EventId {
        EventId::from_ulid(self.claim)
    }

    fn root_events(&mut self) -> Vec<Event> {
        must(root_events(&mut self.host, root()))
    }
}

fn assert_round_trip(mut fixture: Fixture) {
    assert_eq!(fixture.results(), Ok(Vec::new()));
    let result = fixture.result(0);
    assert_eq!(fixture.append(&result, ROOMY), Ok(true));
    assert_eq!(fixture.results(), Ok(vec![result.clone()]));
    let events = fixture.root_events();
    let written = must(events.last().ok_or("no result Event"));
    assert_eq!(
        written.event_type.as_str(),
        "gateway.counterfactual.result.v1"
    );
    assert_eq!(written.entity, entity());
    assert_eq!(written.causation_id, Some(fixture.cause()));
    assert_eq!(
        written.payload.as_slice(),
        must(result.to_payload()).as_slice()
    );
    assert_eq!(
        fixture.inputs(ParentCheckV1::Skip),
        Ok(ClaimInputV1::Readable)
    );
}

#[test]
fn a_member_result_is_written_and_read_back() {
    assert_round_trip(Fixture::new());
}

#[test]
fn a_member_result_is_written_and_read_back_over_sqlite() {
    let directory = must(tempfile::tempdir());
    let path = directory.path().join("store.db").display().to_string();
    assert_round_trip(Fixture::over(StoreConfig::Sqlite { path }));
}

#[test]
fn a_member_with_a_result_gets_no_second_one() {
    let mut fixture = Fixture::new();
    let first = fixture.result(0);
    must(fixture.append(&first, ROOMY));
    let other = MemberResultV1 {
        timeline_id: Some(Ulid::from(4_u128)),
        ..first.clone()
    };
    assert_eq!(fixture.append(&other, 2), Ok(false));
    assert_eq!(fixture.results(), Ok(vec![first]));
}

#[test]
fn each_member_gets_its_own_result_in_timeline_order() {
    let mut fixture = Fixture::new();
    fixture.record.member_count = 2;
    let second = fixture.result(1);
    let first = fixture.result(0);
    must(fixture.append(&second, ROOMY));
    must(fixture.append(&first, ROOMY));
    assert_eq!(fixture.results(), Ok(vec![second, first]));
}

#[test]
fn an_actor_root_holding_every_reserved_type_still_reads_and_writes() {
    let mut fixture = Fixture::new();
    let other = EntityId::from_ulid(Ulid::from(1_u128));
    for event_type in [
        "gateway.counterfactual.request-content.v1",
        "gateway.counterfactual.ensemble-result.v1",
        "gateway.counterfactual.reissue-dispatch.v1",
    ] {
        let event = (other, event_type, vec![0]);
        append_event(&mut fixture.host, root(), event, None);
    }
    let result = fixture.result(0);
    assert_eq!(fixture.append(&result, ROOMY), Ok(true));
    assert_eq!(fixture.results(), Ok(vec![result]));
    assert_eq!(
        fixture.inputs(ParentCheckV1::Skip),
        Ok(ClaimInputV1::Readable)
    );
}

#[test]
fn a_full_root_and_a_result_outside_its_bounds_are_refused() {
    let mut fixture = Fixture::new();
    let result = fixture.result(0);
    assert_eq!(fixture.append(&result, 1), Err(WriteRefusalV1::Refused));
    let outside = fixture.result(16);
    assert_eq!(
        fixture.append(&outside, ROOMY),
        Err(WriteRefusalV1::Refused)
    );
    assert_eq!(fixture.root_events().len(), 1);
}

#[test]
fn another_claims_result_is_not_this_claims() {
    let mut fixture = Fixture::new();
    let other = EntityId::from_ulid(Ulid::from(1_u128));
    let elsewhere = EventId::from_ulid(Ulid::from(1_u128));
    fixture.plant(other, vec![0xff], Some(elsewhere));
    fixture.plant(other, vec![0xff], None);
    assert_eq!(fixture.results(), Ok(Vec::new()));
    assert_eq!(
        fixture.inputs(ParentCheckV1::Skip),
        Ok(ClaimInputV1::Readable)
    );
}

fn assert_corrupt(
    mut fixture: Fixture,
    entity: EntityId,
    payload: Vec<u8>,
    cause: Option<EventId>,
) {
    fixture.plant(entity, payload, cause);
    assert_eq!(
        fixture.inputs(ParentCheckV1::Read),
        Ok(ClaimInputV1::Corrupt)
    );
    assert_eq!(fixture.results(), Err(WriteRefusalV1::Refused));
    let result = fixture.result(0);
    assert_eq!(fixture.append(&result, ROOMY), Err(WriteRefusalV1::Refused));
}

#[test]
fn a_result_record_that_does_not_decode_is_corrupt() {
    let fixture = Fixture::new();
    let cause = Some(fixture.cause());
    assert_corrupt(fixture, entity(), vec![0xff], cause);
}

#[test]
fn a_result_bound_to_the_claim_by_only_one_link_is_corrupt() {
    let other = EntityId::from_ulid(Ulid::from(1_u128));
    let fixture = Fixture::new();
    let payload = must(fixture.result(0).to_payload());
    let cause = Some(fixture.cause());
    assert_corrupt(fixture, other, payload, cause);
    let fixture = Fixture::new();
    let payload = must(fixture.result(0).to_payload());
    assert_corrupt(fixture, entity(), payload, None);
}

#[test]
fn a_result_that_names_another_claim_is_corrupt() {
    let fixture = Fixture::new();
    let named = MemberResultV1 {
        claim_event_id: Ulid::from(1_u128),
        ..fixture.result(0)
    };
    let cause = Some(fixture.cause());
    assert_corrupt(fixture, entity(), must(named.to_payload()), cause);
}

#[test]
fn a_claim_without_its_content_is_corrupt() {
    let mut fixture = Fixture::new();
    fixture.record.request_content_ref.event_id = Ulid::from(1_u128);
    assert_eq!(
        fixture.inputs(ParentCheckV1::Skip),
        Ok(ClaimInputV1::Corrupt)
    );
}

#[test]
fn an_erased_actor_root_erases_the_inputs_and_refuses_the_records() {
    let mut fixture = Fixture::new();
    fixture.host.freeze_timeline_for_test(root());
    assert_eq!(
        fixture.inputs(ParentCheckV1::Read),
        Ok(ClaimInputV1::Erased)
    );
    assert_eq!(fixture.results(), Err(WriteRefusalV1::Erased));
    let result = fixture.result(0);
    assert_eq!(fixture.append(&result, ROOMY), Err(WriteRefusalV1::Erased));
}

#[test]
fn the_parent_is_read_only_when_asked() {
    let mut fixture = Fixture::new();
    assert_eq!(
        fixture.inputs(ParentCheckV1::Skip),
        Ok(ClaimInputV1::Readable)
    );
    assert_eq!(
        fixture.inputs(ParentCheckV1::Read),
        Err(WriteRefusalV1::Refused)
    );
    fixture.open_parent();
    assert_eq!(
        fixture.inputs(ParentCheckV1::Read),
        Ok(ClaimInputV1::Readable)
    );
    fixture.host.freeze_timeline_for_test(parent());
    assert_eq!(
        fixture.inputs(ParentCheckV1::Read),
        Ok(ClaimInputV1::Erased)
    );
    assert_eq!(
        fixture.inputs(ParentCheckV1::Skip),
        Ok(ClaimInputV1::Readable)
    );
}

fn marker(claim: Ulid) -> TerminalMarkerV1 {
    TerminalMarkerV1 {
        claim_event_id: claim,
        state: MemberStateV1::Complete,
        code: None,
    }
}

fn terminal_count(host: &mut ErasureExecutionHostV1) -> usize {
    must(scan_requests(host))
        .events
        .iter()
        .filter(|event| event.event_type.as_str() == TERMINAL_EVENT_TYPE)
        .count()
}

#[test]
fn a_claim_gets_one_marker() {
    let mut fixture = Fixture::new();
    let marker = marker(fixture.claim);
    assert_eq!(
        append_claim_marker(&mut fixture.host, &marker, 1),
        Err(WriteRefusalV1::Refused)
    );
    assert_eq!(
        append_claim_marker(&mut fixture.host, &marker, ROOMY),
        Ok(true)
    );
    assert_eq!(
        append_claim_marker(&mut fixture.host, &marker, ROOMY),
        Ok(false)
    );
    assert_eq!(terminal_count(&mut fixture.host), 1);
}

#[test]
fn an_erased_requests_timeline_refuses_the_marker_as_erased() {
    let mut fixture = Fixture::new();
    fixture
        .host
        .freeze_timeline_for_test(counterfactual_requests_timeline());
    let marker = marker(fixture.claim);
    assert_eq!(
        append_claim_marker(&mut fixture.host, &marker, ROOMY),
        Err(WriteRefusalV1::Erased)
    );
}

#[test]
fn every_host_error_has_its_refusal() {
    let cases = [
        (
            ErasureHostErrorV1::RecoveryUnavailable,
            WriteRefusalV1::Refused,
        ),
        (ErasureHostErrorV1::AccessFrozen, WriteRefusalV1::Erased),
        (ErasureHostErrorV1::StaleGeneration, WriteRefusalV1::Refused),
        (
            ErasureHostErrorV1::AuthorizationDenied,
            WriteRefusalV1::Refused,
        ),
        (ErasureHostErrorV1::Conflict, WriteRefusalV1::Refused),
        (ErasureHostErrorV1::AdapterFailure, WriteRefusalV1::Refused),
        (ErasureHostErrorV1::ModeBindingStale, WriteRefusalV1::Stale),
    ];
    for (error, expected) in cases {
        assert_eq!(refusal_of(error), expected);
        assert_eq!(marker_refusal(RequestsErrorV1::Host(error)), expected);
    }
}

#[test]
fn read_and_marker_failures_keep_their_cause() {
    let stale = ErasureHostErrorV1::ModeBindingStale;
    let authority = ConsentAuthorityErrorV1::Quarantined;
    let reads = [
        (
            ConsentSnapshotReadErrorV1::Host(stale),
            WriteRefusalV1::Stale,
        ),
        (
            ConsentSnapshotReadErrorV1::Read(stale),
            WriteRefusalV1::Stale,
        ),
        (
            ConsentSnapshotReadErrorV1::Authority(authority),
            WriteRefusalV1::Refused,
        ),
    ];
    for (error, expected) in reads {
        assert_eq!(marker_refusal(RequestsErrorV1::Read(error)), expected);
    }
}

#[test]
fn only_a_content_refusal_that_may_pass_is_returned() {
    let authority = ConsentAuthorityErrorV1::Quarantined;
    let cases = [
        (Ok(()), Ok(ClaimInputV1::Readable)),
        (
            Err(InterventionValuesErrorV1::Erased),
            Ok(ClaimInputV1::Erased),
        ),
        (
            Err(InterventionValuesErrorV1::Missing),
            Ok(ClaimInputV1::Corrupt),
        ),
        (
            Err(InterventionValuesErrorV1::Corrupt),
            Ok(ClaimInputV1::Corrupt),
        ),
        (
            Err(InterventionValuesErrorV1::Host(
                ErasureHostErrorV1::ModeBindingStale,
            )),
            Err(WriteRefusalV1::Stale),
        ),
        (
            Err(InterventionValuesErrorV1::Authority(authority)),
            Err(WriteRefusalV1::Refused),
        ),
    ];
    for (loaded, expected) in cases {
        assert_eq!(content_answer(loaded), expected);
    }
}

#[test]
fn a_member_of_an_ensemble_is_stored_with_its_place() {
    let mut fixture = Fixture::new();
    fixture.record.kind = CounterfactualKindV1::Ensemble;
    fixture.record.member_count = 2;
    let result = fixture.result(1);
    assert_eq!(fixture.append(&result, ROOMY), Ok(true));
    let placed = MemberResultV1 {
        ensemble: Some(EnsembleRefV1 {
            replicate_ensemble_id: replicate_ensemble_id(entity().inner()),
            condition_index: 1,
            replicate_index: 0,
        }),
        ..result
    };
    assert_eq!(fixture.results(), Ok(vec![placed]));
}

#[test]
fn a_written_result_takes_its_tier_and_claim_from_the_claims_profile() {
    for (profile_id, tier, claim) in [
        (
            "deterministic-local-v1",
            ReplayTierV1::Strict,
            CounterfactualClaimV1::ProfileRecomputation,
        ),
        (
            "recorded-local-v1",
            ReplayTierV1::Recorded,
            CounterfactualClaimV1::RecordedCounterfactual,
        ),
    ] {
        let mut fixture = Fixture::new();
        fixture.record.profile_id = profile_id.to_owned();
        let mut result = fixture.result(0);
        result.labels.people_after_cut = PeopleAfterCutV1::HeldFixed;
        result.labels.stop_reason = Some(StopReasonV1::PopulationMemberIsPerson);
        assert_eq!(fixture.append(&result, ROOMY), Ok(true));
        let written = fixture.results().map(|results| results[0].labels);
        assert_eq!(
            written,
            Ok(MemberLabelsV1 {
                counterfactual_claim: claim,
                tier,
                people_after_cut: PeopleAfterCutV1::HeldFixed,
                stop_reason: Some(StopReasonV1::PopulationMemberIsPerson),
            }),
            "{profile_id}"
        );
    }
}

/// A result of two completed members of `claim` without measures.
fn ensemble_record(claim: Ulid) -> EnsembleResultRecordV1 {
    let condition = |condition_index| ResultConditionV1 {
        condition_index,
        label: "base".to_owned(),
        condition: crate::executor::counterfactual::records::ConditionV1::Ordinary,
        common_random_numbers: true,
        provider_change: None,
        complete_members: 1,
        excluded_members: 0,
        exclusion_rate_differs_from_control: false,
        mixed_models: false,
        measures: Vec::new(),
    };
    let member = |ordinal| ResultMemberV1 {
        ordinal,
        condition_index: ordinal,
        replicate_index: 0,
        counterfactual_claim: MemberLabelsV1::default().counterfactual_claim,
        control_check: false,
        state: MemberStateV1::Complete,
        reached_tick: Some(10),
        failure: None,
        stop_reason: None,
        cfr1_digest: Some([0x5a; 32]),
        model_set: Vec::new(),
        horizon_bound_ticks: None,
        values: Vec::new(),
    };
    EnsembleResultRecordV1 {
        claim_event_id: claim,
        tier: ReplayTierV1::Strict,
        control_check_recorded: false,
        people_after_cut: PeopleAfterCutV1::Absent,
        people_withheld: None,
        control_check: None,
        served_models: Vec::new(),
        measures: Vec::new(),
        measures_outcome: MeasuresOutcomeV1::Complete,
        conditions: vec![condition(0), condition(1)],
        members: vec![member(0), member(1)],
    }
}

fn append_ensemble(
    fixture: &mut Fixture,
    record: &EnsembleResultRecordV1,
    max: u64,
) -> Result<(), WriteRefusalV1> {
    let claim = ClaimRefV1 {
        claim_event_id: fixture.claim,
        entity: entity(),
        record: &fixture.record,
    };
    append_ensemble_result(&mut fixture.host, claim, record, max)
}

fn stored_ensemble(
    fixture: &mut Fixture,
) -> Result<Option<EnsembleResultRecordV1>, WriteRefusalV1> {
    let claim = ClaimRefV1 {
        claim_event_id: fixture.claim,
        entity: entity(),
        record: &fixture.record,
    };
    read_ensemble_result_record(&mut fixture.host, claim)
}

#[test]
fn an_ensemble_result_is_written_once_and_read_back() {
    let mut fixture = Fixture::new();
    assert_eq!(stored_ensemble(&mut fixture), Ok(None));
    let record = ensemble_record(fixture.claim);
    assert_eq!(append_ensemble(&mut fixture, &record, ROOMY), Ok(()));
    assert_eq!(stored_ensemble(&mut fixture), Ok(Some(record.clone())));
    let events = fixture.root_events();
    let written = must(events.last().ok_or("no result Event"));
    assert_eq!(
        written.event_type.as_str(),
        "gateway.counterfactual.ensemble-result.v1"
    );
    assert_eq!(written.causation_id, Some(fixture.cause()));
    let mut other = record.clone();
    other.tier = ReplayTierV1::Recorded;
    assert_eq!(append_ensemble(&mut fixture, &other, ROOMY), Ok(()));
    assert_eq!(fixture.root_events().len(), events.len());
}

#[test]
fn an_ensemble_result_that_is_not_the_claims_own_is_corrupt() {
    let refused = Err(WriteRefusalV1::Refused);
    let mut full = Fixture::new();
    let record = ensemble_record(full.claim);
    assert_eq!(
        append_ensemble(&mut full, &record, 1),
        Err(WriteRefusalV1::Refused)
    );
    let elsewhere = EventId::from_ulid(Ulid::from(1_u128));
    let stranger = EntityId::from_ulid(Ulid::from(1_u128));
    for (by, cause, names_claim, payload_ok) in [
        (stranger, None, true, true),
        (entity(), Some(elsewhere), true, true),
        (entity(), None, false, true),
        (entity(), None, true, false),
    ] {
        let mut fixture = Fixture::new();
        let claim = if names_claim {
            fixture.claim
        } else {
            Ulid::from(1_u128)
        };
        let payload = if payload_ok {
            must(ensemble_record(claim).to_payload())
        } else {
            vec![0xff]
        };
        let cause = cause.unwrap_or_else(|| fixture.cause());
        let event = (by, ENSEMBLE_RESULT_EVENT_TYPE, payload);
        append_event(&mut fixture.host, root(), event, Some(cause));
        assert_eq!(stored_ensemble(&mut fixture).map(drop), refused);
    }
    let mut twice = Fixture::new();
    let payload = must(ensemble_record(twice.claim).to_payload());
    let cause = twice.cause();
    for _ in 0..2 {
        let event = (entity(), ENSEMBLE_RESULT_EVENT_TYPE, payload.clone());
        append_event(&mut twice.host, root(), event, Some(cause));
    }
    assert_eq!(stored_ensemble(&mut twice).map(drop), refused);
}
