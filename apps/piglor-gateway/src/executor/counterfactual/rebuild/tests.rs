use std::time::Instant;

use pos_core::{
    CanonicalBytes, EntityId, EventId, Hash, Kind, SchemaVersion, Seq, TimelineId, WallTime,
};

use super::*;
use crate::executor::counterfactual::{
    quota::{QuotaLimitsV1, QuotaRefusalV1},
    records::{
        replay::ReplayClaimRecordV1, ConsentRefsV1, CounterfactualKindV1, EventRefV1, ParentCutV1,
        RequestedClaimV1, RoomRevisionRefV1,
    },
    timelines::CounterfactualTimelinesV1,
};

const REPLAY: [u8; 7] = [0x82, 0x64, b'R', b'R', b'Q', b'1', 0x00];
const PRINCIPAL: u8 = 100;
const ACTOR: u8 = 101;

fn ulid(number: u8) -> Ulid {
    Ulid::from(u128::from(number))
}

fn record(members: u8) -> ClaimRecordV1 {
    ClaimRecordV1 {
        kind: CounterfactualKindV1::Ensemble,
        principal_id: ulid(PRINCIPAL),
        actor_entity_id: ulid(ACTOR),
        preview_id: ulid(ACTOR),
        scenario_room: RoomRevisionRefV1 {
            room_id: ulid(ACTOR),
            revision: 1,
            provenance_digest: [1; 32],
        },
        parent_cut: ParentCutV1 {
            timeline_id: ulid(ACTOR),
            seq: 1,
        },
        horizon_ticks: 1,
        profile_id: "deterministic-local-v1".to_owned(),
        profile_digest: [2; 32],
        trust_policy_digest: [3; 32],
        consent_refs: ConsentRefsV1 {
            room: ulid(ACTOR),
            grant: ulid(ACTOR),
        },
        member_count: members,
        request_content_ref: EventRefV1 {
            timeline_id: ulid(ACTOR),
            event_id: ulid(ACTOR),
        },
        mode_profile_digest: [4; 32],
    }
}

fn event(id: u8, event_type: &str, payload: &[u8], cause: Option<u8>) -> Event {
    Event {
        id: EventId::from_ulid(ulid(id)),
        entity: EntityId::from_ulid(ulid(ACTOR)),
        event_type: Kind::new(event_type),
        payload: CanonicalBytes::from_vec(payload.to_vec()),
        wall_time: WallTime::from_micros(0),
        seq: Seq::from_u64(u64::from(id)),
        causation_id: cause.map(|cause| EventId::from_ulid(ulid(cause))),
        correlation_id: None,
        schema_version: SchemaVersion::V1,
        signature: None,
        signature_identity: None,
        origin: None,
        payload_hash: Hash::from_bytes([0; 32]),
    }
}

fn claim(id: u8, members: u8) -> Event {
    let payload = record(members).to_payload().unwrap_or_default();
    event(id, REQUEST_EVENT_TYPE, &payload, None)
}

fn corrupt(id: u8) -> Event {
    event(id, REQUEST_EVENT_TYPE, &[0xff], None)
}

fn replay(id: u8) -> Event {
    event(id, REQUEST_EVENT_TYPE, &REPLAY, None)
}

fn marker(id: u8, cause: Option<u8>) -> Event {
    event(id, TERMINAL_EVENT_TYPE, &[0xff], cause)
}

fn other(id: u8) -> Event {
    event(id, "note", &[], None)
}

fn classified(events: &[Event]) -> HostClassificationV1 {
    HostClassificationV1::of(events)
}

fn markers_of(classification: &HostClassificationV1) -> Vec<Option<Ulid>> {
    classification
        .claims
        .iter()
        .map(|claim| claim.marker)
        .collect()
}

fn ids(numbers: &[u8]) -> Vec<Ulid> {
    numbers.iter().copied().map(ulid).collect()
}

#[test]
fn the_first_marker_after_a_claim_ends_it() {
    let events = [
        claim(1, 2),
        claim(2, 2),
        marker(3, Some(1)),
        marker(4, Some(2)),
    ];
    let classification = classified(&events);
    assert_eq!(
        markers_of(&classification),
        vec![Some(ulid(3)), Some(ulid(4))]
    );
    assert_eq!(classification.strays, Vec::<Ulid>::new());
    assert_eq!(classification.marker_of(ulid(2)), Some(ulid(4)));
    assert_eq!(classification.marker_of(ulid(9)), None);
}

#[test]
fn every_other_event_is_a_stray() {
    let events = [
        claim(1, 2),
        marker(2, Some(1)),
        marker(3, Some(1)),
        marker(4, Some(99)),
        marker(5, None),
        other(6),
    ];
    let classification = classified(&events);
    assert_eq!(markers_of(&classification), vec![Some(ulid(2))]);
    assert_eq!(classification.strays, ids(&[3, 4, 5, 6]));
}

#[test]
fn a_marker_before_its_claim_is_a_stray() {
    let events = [marker(1, Some(2)), claim(2, 2), marker(3, Some(2))];
    let classification = classified(&events);
    assert_eq!(classification.strays, ids(&[1]));
    assert_eq!(markers_of(&classification), vec![Some(ulid(3))]);
}

#[test]
fn a_marker_ends_a_corrupt_claim_whatever_its_payload() {
    let events = [corrupt(1), marker(2, Some(1))];
    let classification = classified(&events);
    assert_eq!(markers_of(&classification), vec![Some(ulid(2))]);
    assert_eq!(classification.strays, Vec::<Ulid>::new());
}

#[test]
fn a_claim_reads_as_readable_corrupt_or_replay() {
    let events = [claim(1, 2), corrupt(2), replay(3)];
    let reads: Vec<HostClaimV1> = classified(&events)
        .claims
        .into_iter()
        .map(|claim| claim.claim)
        .collect();
    assert_eq!(
        reads,
        vec![
            HostClaimV1::Readable(Box::new(record(2))),
            HostClaimV1::Corrupt,
            HostClaimV1::Replay(None),
        ]
    );
}

#[test]
fn the_timelines_set_rebuilds_from_readable_and_corrupt_claims_only() {
    let events = [claim(1, 2), corrupt(2), replay(3)];
    let classification = classified(&events);
    let claims = classification.rebuild_claims();
    assert_eq!(
        claims,
        vec![
            RebuildClaimV1::readable(ulid(1), &record(2)),
            RebuildClaimV1::corrupt(ulid(2)),
        ]
    );
}

#[test]
fn the_rebuilt_set_holds_the_children_the_lookup_finds() {
    let events = [claim(1, 2), corrupt(2)];
    let child = TimelineId::from_ulid(ulid(50));
    let mut looked_up = 0_u32;
    let set = CounterfactualTimelinesV1::rebuild(classified(&events).rebuild_claims(), |_| {
        looked_up += 1;
        Ok::<_, ()>((looked_up == 2).then_some(child))
    });
    assert_eq!(looked_up, 2 + 16);
    assert_eq!(set.map(|set| set.member(ulid(1), 1)), Ok(Some(child)));
}

#[test]
fn only_a_corrupt_claim_without_a_marker_is_unended() {
    let events = [
        corrupt(1),
        corrupt(2),
        marker(3, Some(2)),
        replay(4),
        claim(5, 2),
    ];
    let unended = classified(&events).unended_corrupt();
    assert_eq!(unended, ids(&[1]));
}

const fn limits(requests: usize) -> QuotaLimitsV1 {
    QuotaLimitsV1 {
        in_flight: 4,
        per_minute: 32,
        running: 3,
        requests,
    }
}

fn restored(requests: usize) -> (CounterfactualQuotaV1, Vec<Ulid>) {
    let events = [
        claim(1, 3),
        claim(2, 3),
        marker(3, Some(2)),
        corrupt(4),
        replay(5),
        other(6),
        marker(7, Some(2)),
    ];
    let mut quota = CounterfactualQuotaV1::new(limits(requests));
    let mut asked = Vec::new();
    let outcome = classified(&events).restore(&mut quota, |claim, _| {
        asked.push(claim);
        Ok::<_, ()>(vec![0])
    });
    assert_eq!(outcome, Ok(()));
    (quota, asked)
}

fn check(quota: &CounterfactualQuotaV1, members: u8) -> Result<(), QuotaRefusalV1> {
    let now = Instant::now();
    quota.check_commit(ulid(PRINCIPAL), ulid(ACTOR), members, 1_000, now, || true)
}

#[test]
fn a_restore_asks_for_the_ended_members_of_an_unmarked_claim_only() {
    let (quota, asked) = restored(100);
    assert_eq!(asked, vec![ulid(1)]);
    assert_eq!(check(&quota, 1), Ok(()));
    assert_eq!(check(&quota, 2), Err(QuotaRefusalV1::Running));
}

#[test]
fn a_restore_counts_every_claim_and_stray_toward_the_host_ceiling() {
    let (full, _) = restored(5);
    let (room, _) = restored(6);
    assert_eq!(check(&full, 1), Err(QuotaRefusalV1::HostCeiling));
    assert_eq!(check(&room, 1), Ok(()));
}

#[test]
fn a_restore_stops_at_the_first_error_of_the_ended_members() {
    let events = [claim(1, 2), claim(2, 2), other(3)];
    let mut quota = CounterfactualQuotaV1::new(limits(100));
    let mut asked = 0_u32;
    let outcome = classified(&events).restore(&mut quota, |_, _| {
        asked += 1;
        Err("unreadable")
    });
    assert_eq!(outcome, Err("unreadable"));
    assert_eq!(asked, 1);
}

fn decodable_replay(id: u8) -> Event {
    let record = ReplayClaimRecordV1 {
        principal_id: ulid(PRINCIPAL),
        actor_entity_id: ulid(ACTOR),
        export_id: ulid(ACTOR),
        profile_id: "replay-v1".to_owned(),
        profile_digest: [2; 32],
        minimum_replay_claim: RequestedClaimV1::Exact,
        consent_ref: ulid(ACTOR),
        mode_profile_digest: [4; 32],
        request_content_ref: EventRefV1 {
            timeline_id: ulid(ACTOR),
            event_id: ulid(ACTOR),
        },
        timeline_id: ulid(ACTOR),
    };
    let payload = record.to_payload().unwrap_or_default();
    event(id, REQUEST_EVENT_TYPE, &payload, None)
}

/// A Replay counts as one running member until its marker.
#[test]
fn a_restored_replay_counts_as_one_member_until_its_marker() {
    let events = [decodable_replay(1), decodable_replay(2), marker(3, Some(2))];
    let mut quota = CounterfactualQuotaV1::new(limits(100));
    let outcome = classified(&events).restore(&mut quota, |_, _| Ok::<_, ()>(Vec::new()));
    assert_eq!(outcome, Ok(()));
    assert_eq!(check(&quota, 2), Ok(()));
    assert_eq!(check(&quota, 3), Err(QuotaRefusalV1::Running));
}
