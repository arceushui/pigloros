use super::*;
use crate::executor::counterfactual::records::{
    ConsentRefsV1, CounterfactualKindV1, EventRefV1, ParentCutV1, RoomRevisionRefV1,
};

const PRINCIPAL: &str = "01JFAAAAAAAAAAAAAAAAAAAAAA";
const OTHER_PRINCIPAL: &str = "01JFBBBBBBBBBBBBBBBBBBBBBB";
const ACTOR: &str = "01JFCCCCCCCCCCCCCCCCCCCCCC";
const OTHER_ACTOR: &str = "01JFDDDDDDDDDDDDDDDDDDDDDD";
const CLAIM: &str = "01JFKKKKKKKKKKKKKKKKKKKKKK";
const OTHER_CLAIM: &str = "01JFLLLLLLLLLLLLLLLLLLLLLL";
const SMALL: QuotaLimitsV1 = QuotaLimitsV1 {
    in_flight: 2,
    per_minute: 2,
    running: 3,
    requests: 2,
};

fn ulid(text: &str) -> Ulid {
    Ulid::from_string(text).unwrap_or_default()
}

fn ledger() -> CounterfactualQuotaV1 {
    CounterfactualQuotaV1::new(SMALL)
}

fn record(principal: &str, actor: &str, members: u8) -> ClaimRecordV1 {
    ClaimRecordV1 {
        kind: CounterfactualKindV1::Ensemble,
        principal_id: ulid(principal),
        actor_entity_id: ulid(actor),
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

fn admit(ledger: &mut CounterfactualQuotaV1, claim: &str, members: u8, now: Instant) {
    ledger.admit_claim(ulid(claim), ulid(PRINCIPAL), ulid(ACTOR), members, now);
}

#[test]
fn served_limits_are_the_documented_bounds() {
    assert_eq!(
        QuotaLimitsV1::SERVED,
        QuotaLimitsV1 {
            in_flight: 4,
            per_minute: 32,
            running: 16,
            requests: 5_000,
        }
    );
}

#[test]
fn in_flight_slots_run_out_and_come_back() {
    let mut ledger = ledger();
    assert_eq!(ledger.begin_in_flight(ulid(PRINCIPAL)), Ok(()));
    assert_eq!(ledger.begin_in_flight(ulid(PRINCIPAL)), Ok(()));
    assert_eq!(
        ledger.begin_in_flight(ulid(PRINCIPAL)),
        Err(QuotaRefusalV1::InFlight)
    );
    assert_eq!(ledger.begin_in_flight(ulid(OTHER_PRINCIPAL)), Ok(()));
    ledger.end_in_flight(ulid(PRINCIPAL));
    assert_eq!(ledger.begin_in_flight(ulid(PRINCIPAL)), Ok(()));
}

#[test]
fn ending_an_unknown_in_flight_slot_leaves_none_taken() {
    let mut ledger = ledger();
    ledger.end_in_flight(ulid(PRINCIPAL));
    assert_eq!(ledger.begin_in_flight(ulid(PRINCIPAL)), Ok(()));
    assert_eq!(ledger.begin_in_flight(ulid(PRINCIPAL)), Ok(()));
    assert_eq!(
        ledger.begin_in_flight(ulid(PRINCIPAL)),
        Err(QuotaRefusalV1::InFlight)
    );
}

#[test]
fn the_window_counts_only_admitted_claims() {
    let mut ledger = ledger();
    let start = Instant::now();
    assert_eq!(ledger.check_per_minute(ulid(PRINCIPAL), start), Ok(()));
    assert_eq!(ledger.check_per_minute(ulid(PRINCIPAL), start), Ok(()));
    admit(&mut ledger, CLAIM, 1, start);
    assert_eq!(ledger.check_per_minute(ulid(PRINCIPAL), start), Ok(()));
    admit(&mut ledger, OTHER_CLAIM, 1, start);
    assert_eq!(
        ledger.check_per_minute(ulid(PRINCIPAL), start),
        Err(QuotaRefusalV1::PerMinute {
            retry_after: Duration::from_mins(1)
        })
    );
    assert_eq!(
        ledger.check_per_minute(ulid(OTHER_PRINCIPAL), start),
        Ok(())
    );
}

#[test]
fn a_full_window_reports_the_time_left() {
    let mut ledger = ledger();
    let start = Instant::now();
    admit(&mut ledger, CLAIM, 1, start);
    admit(&mut ledger, OTHER_CLAIM, 1, start);
    let later = start + Duration::from_secs(45);
    assert_eq!(
        ledger.check_per_minute(ulid(PRINCIPAL), later),
        Err(QuotaRefusalV1::PerMinute {
            retry_after: Duration::from_secs(15)
        })
    );
}

#[test]
fn the_window_reopens_exactly_when_it_closes() {
    let mut ledger = ledger();
    let start = Instant::now();
    admit(&mut ledger, CLAIM, 1, start);
    admit(&mut ledger, OTHER_CLAIM, 1, start);
    let almost = start + Duration::from_secs(59);
    assert!(ledger.check_per_minute(ulid(PRINCIPAL), almost).is_err());
    let closed = start + Duration::from_mins(1);
    assert_eq!(ledger.check_per_minute(ulid(PRINCIPAL), closed), Ok(()));
    admit(&mut ledger, "01JFMMMMMMMMMMMMMMMMMMMMMM", 1, closed);
    assert_eq!(ledger.check_per_minute(ulid(PRINCIPAL), closed), Ok(()));
}

#[test]
fn running_members_are_summed_per_principal() {
    let mut ledger = ledger();
    let now = Instant::now();
    assert_eq!(ledger.check_running(ulid(PRINCIPAL), 3), Ok(()));
    assert_eq!(
        ledger.check_running(ulid(PRINCIPAL), 4),
        Err(QuotaRefusalV1::Running)
    );
    admit(&mut ledger, CLAIM, 2, now);
    assert_eq!(ledger.check_running(ulid(PRINCIPAL), 1), Ok(()));
    assert_eq!(
        ledger.check_running(ulid(PRINCIPAL), 2),
        Err(QuotaRefusalV1::Running)
    );
    assert_eq!(ledger.check_running(ulid(OTHER_PRINCIPAL), 3), Ok(()));
}

#[test]
fn an_ended_member_and_an_ended_claim_free_their_slots() {
    let mut ledger = ledger();
    let now = Instant::now();
    admit(&mut ledger, CLAIM, 3, now);
    assert!(ledger.check_running(ulid(PRINCIPAL), 1).is_err());
    ledger.member_ended(ulid(CLAIM));
    assert_eq!(ledger.check_running(ulid(PRINCIPAL), 1), Ok(()));
    assert!(ledger.check_running(ulid(PRINCIPAL), 2).is_err());
    ledger.claim_ended(ulid(CLAIM));
    assert_eq!(ledger.check_running(ulid(PRINCIPAL), 3), Ok(()));
}

#[test]
fn ending_an_unknown_claim_changes_nothing() {
    let mut ledger = ledger();
    let now = Instant::now();
    admit(&mut ledger, CLAIM, 2, now);
    ledger.member_ended(ulid(OTHER_CLAIM));
    ledger.claim_ended(ulid(OTHER_CLAIM));
    assert!(ledger.check_running(ulid(PRINCIPAL), 2).is_err());
    assert_eq!(ledger.check_running(ulid(PRINCIPAL), 1), Ok(()));
}

#[test]
fn ending_more_members_than_open_stops_at_zero() {
    let mut ledger = ledger();
    admit(&mut ledger, CLAIM, 1, Instant::now());
    ledger.member_ended(ulid(CLAIM));
    ledger.member_ended(ulid(CLAIM));
    assert_eq!(ledger.check_running(ulid(PRINCIPAL), 3), Ok(()));
}

#[test]
fn the_host_ceiling_counts_every_claim_even_a_finished_one() {
    let mut ledger = ledger();
    let now = Instant::now();
    assert_eq!(ledger.check_host_ceiling(), Ok(()));
    admit(&mut ledger, CLAIM, 1, now);
    assert_eq!(ledger.check_host_ceiling(), Ok(()));
    ledger.claim_ended(ulid(CLAIM));
    admit(&mut ledger, OTHER_CLAIM, 1, now);
    assert_eq!(
        ledger.check_host_ceiling(),
        Err(QuotaRefusalV1::HostCeiling)
    );
}

#[test]
fn the_actor_root_must_hold_the_request_and_every_unwritten_result() {
    let mut ledger = ledger();
    let now = Instant::now();
    assert_eq!(ledger.check_actor_root(ulid(ACTOR), 2, 3), Ok(()));
    assert_eq!(
        ledger.check_actor_root(ulid(ACTOR), 2, 2),
        Err(QuotaRefusalV1::ActorRoot)
    );
    admit(&mut ledger, CLAIM, 2, now);
    assert_eq!(ledger.check_actor_root(ulid(ACTOR), 2, 5), Ok(()));
    assert_eq!(
        ledger.check_actor_root(ulid(ACTOR), 2, 4),
        Err(QuotaRefusalV1::ActorRoot)
    );
    assert_eq!(ledger.check_actor_root(ulid(OTHER_ACTOR), 2, 3), Ok(()));
}

#[test]
fn a_written_result_lowers_the_actor_reservation() {
    let mut ledger = ledger();
    admit(&mut ledger, CLAIM, 2, Instant::now());
    ledger.member_ended(ulid(CLAIM));
    assert_eq!(ledger.check_actor_root(ulid(ACTOR), 1, 3), Ok(()));
    assert!(ledger.check_actor_root(ulid(ACTOR), 1, 2).is_err());
}

#[test]
fn restoring_a_claim_counts_its_unwritten_members() {
    let mut ledger = ledger();
    ledger.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 3), 1, false);
    assert_eq!(ledger.check_running(ulid(PRINCIPAL), 1), Ok(()));
    assert!(ledger.check_running(ulid(PRINCIPAL), 2).is_err());
    assert_eq!(ledger.check_actor_root(ulid(ACTOR), 1, 4), Ok(()));
    assert!(ledger.check_actor_root(ulid(ACTOR), 1, 3).is_err());
}

#[test]
fn restoring_a_terminal_claim_holds_no_member_but_still_fills_the_host() {
    let mut ledger = ledger();
    ledger.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 3), 0, true);
    assert_eq!(ledger.check_running(ulid(PRINCIPAL), 3), Ok(()));
    assert_eq!(ledger.check_actor_root(ulid(ACTOR), 1, 2), Ok(()));
    ledger.restore_claim(ulid(OTHER_CLAIM), &record(PRINCIPAL, ACTOR, 1), 0, true);
    assert!(ledger.check_host_ceiling().is_err());
}

#[test]
fn restoring_more_results_than_members_leaves_none_open() {
    let mut ledger = ledger();
    ledger.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 2), 5, false);
    assert_eq!(ledger.check_running(ulid(PRINCIPAL), 3), Ok(()));
}
