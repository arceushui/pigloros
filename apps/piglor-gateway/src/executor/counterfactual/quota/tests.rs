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
const ROOMY: u64 = 1_000;

fn ulid(text: &str) -> Ulid {
    Ulid::from_string(text).unwrap_or_default()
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

fn admit(ledger: &mut CounterfactualQuotaV1, claim: &str, members: u8, now: Instant) -> bool {
    ledger.admit_claim(ulid(claim), ulid(PRINCIPAL), ulid(ACTOR), members, now)
}

fn commit(
    ledger: &CounterfactualQuotaV1,
    members: u8,
    free_slots: u64,
    now: Instant,
) -> Result<(), QuotaRefusalV1> {
    ledger.check_commit(
        ulid(PRINCIPAL),
        ulid(ACTOR),
        members,
        free_slots,
        now,
        || true,
    )
}

fn running(ledger: &CounterfactualQuotaV1, members: u8) -> Result<(), QuotaRefusalV1> {
    ledger.check_running(ulid(PRINCIPAL), members)
}

fn actor_root(
    ledger: &CounterfactualQuotaV1,
    members: u8,
    free: u64,
) -> Result<(), QuotaRefusalV1> {
    ledger.check_actor_root(ulid(ACTOR), members, free)
}

fn limits(per_minute: u32, running: u64, requests: usize) -> QuotaLimitsV1 {
    QuotaLimitsV1 {
        in_flight: 2,
        per_minute,
        running,
        requests,
    }
}

const ORDER: [QuotaRefusalV1; 5] = [
    QuotaRefusalV1::PerMinute {
        retry_after: Duration::from_mins(1),
    },
    QuotaRefusalV1::Running,
    QuotaRefusalV1::HostCeiling,
    QuotaRefusalV1::RootTimelines,
    QuotaRefusalV1::ActorRoot,
];

const TIGHT_ONE: u64 = 1;
const ROOMY_COUNT: u32 = 1_000;
const ROOMY_REQUESTS: usize = 1_000;

fn violating(mask: usize, now: Instant) -> Result<(), QuotaRefusalV1> {
    let tight = |bit: usize| mask & (1 << bit) != 0;
    let tight_limits = limits(
        if tight(0) { 1 } else { ROOMY_COUNT },
        if tight(1) { TIGHT_ONE } else { ROOMY },
        if tight(2) { 1 } else { ROOMY_REQUESTS },
    );
    let mut ledger = CounterfactualQuotaV1::new(tight_limits);
    admit(&mut ledger, CLAIM, 1, now);
    let free = if tight(4) { 2 } else { ROOMY };
    ledger.check_commit(ulid(PRINCIPAL), ulid(ACTOR), 1, free, now, || !tight(3))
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
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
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
fn ending_an_unknown_in_flight_slot_inserts_nothing() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    ledger.end_in_flight(ulid(PRINCIPAL));
    assert_eq!(ledger, CounterfactualQuotaV1::new(SMALL));
}

#[test]
fn a_released_in_flight_entry_is_removed() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    assert_eq!(ledger.begin_in_flight(ulid(PRINCIPAL)), Ok(()));
    assert_eq!(ledger.begin_in_flight(ulid(PRINCIPAL)), Ok(()));
    ledger.end_in_flight(ulid(PRINCIPAL));
    assert_ne!(ledger, CounterfactualQuotaV1::new(SMALL));
    ledger.end_in_flight(ulid(PRINCIPAL));
    assert_eq!(ledger, CounterfactualQuotaV1::new(SMALL));
}

#[test]
fn the_window_counts_only_admitted_claims() {
    let mut ledger = CounterfactualQuotaV1::new(limits(2, 3, 100));
    let start = Instant::now();
    assert_eq!(commit(&ledger, 1, ROOMY, start), Ok(()));
    assert_eq!(commit(&ledger, 1, ROOMY, start), Ok(()));
    admit(&mut ledger, CLAIM, 1, start);
    assert_eq!(commit(&ledger, 1, ROOMY, start), Ok(()));
    admit(&mut ledger, OTHER_CLAIM, 1, start);
    assert_eq!(commit(&ledger, 1, ROOMY, start), Err(ORDER[0]));
    let other = ledger.check_commit(
        ulid(OTHER_PRINCIPAL),
        ulid(OTHER_ACTOR),
        1,
        ROOMY,
        start,
        || true,
    );
    assert_eq!(other, Ok(()));
}

#[test]
fn a_full_window_reports_the_time_left() {
    let mut ledger = CounterfactualQuotaV1::new(limits(2, ROOMY, 100));
    let start = Instant::now();
    admit(&mut ledger, CLAIM, 1, start);
    admit(&mut ledger, OTHER_CLAIM, 1, start);
    let later = start + Duration::from_secs(45);
    assert_eq!(
        commit(&ledger, 1, ROOMY, later),
        Err(QuotaRefusalV1::PerMinute {
            retry_after: Duration::from_secs(15)
        })
    );
}

#[test]
fn the_window_reopens_exactly_when_it_closes() {
    let mut ledger = CounterfactualQuotaV1::new(limits(2, ROOMY, 100));
    let start = Instant::now();
    admit(&mut ledger, CLAIM, 1, start);
    admit(&mut ledger, OTHER_CLAIM, 1, start);
    let almost = start + Duration::from_secs(59);
    assert_eq!(
        commit(&ledger, 1, ROOMY, almost),
        Err(QuotaRefusalV1::PerMinute {
            retry_after: Duration::from_secs(1)
        })
    );
    let closed = start + Duration::from_mins(1);
    assert_eq!(commit(&ledger, 1, ROOMY, closed), Ok(()));
    admit(&mut ledger, "01JFMMMMMMMMMMMMMMMMMMMMMM", 1, closed);
    assert_eq!(commit(&ledger, 1, ROOMY, closed), Ok(()));
}

#[test]
fn an_expired_window_is_pruned_when_the_next_claim_is_admitted() {
    let mut ledger = CounterfactualQuotaV1::new(limits(5, ROOMY, 100));
    let start = Instant::now();
    ledger.admit_claim(
        ulid(CLAIM),
        ulid(OTHER_PRINCIPAL),
        ulid(OTHER_ACTOR),
        1,
        start,
    );
    admit(&mut ledger, OTHER_CLAIM, 1, start + Duration::from_mins(2));
    assert_eq!(ledger.windows.len(), 1);
    assert!(ledger.windows.contains_key(&ulid(PRINCIPAL)));
}

#[test]
fn a_live_window_survives_another_principals_admission() {
    let mut ledger = CounterfactualQuotaV1::new(limits(5, ROOMY, 100));
    let start = Instant::now();
    ledger.admit_claim(
        ulid(CLAIM),
        ulid(OTHER_PRINCIPAL),
        ulid(OTHER_ACTOR),
        1,
        start,
    );
    admit(&mut ledger, OTHER_CLAIM, 1, start + Duration::from_secs(30));
    assert_eq!(ledger.windows.len(), 2);
}

#[test]
fn a_refused_check_leaves_the_ledger_unchanged() {
    let mut ledger = CounterfactualQuotaV1::new(limits(1, ROOMY, 100));
    let now = Instant::now();
    admit(&mut ledger, CLAIM, 1, now);
    let before = ledger.clone();
    assert_eq!(commit(&ledger, 1, ROOMY, now), Err(ORDER[0]));
    assert_eq!(commit(&ledger, 1, ROOMY, now), Err(ORDER[0]));
    assert_eq!(ledger, before);
}

#[test]
fn checks_run_in_order_and_return_the_first_refusal() {
    let now = Instant::now();
    assert_eq!(violating(0, now), Ok(()));
    for mask in 1_usize..32 {
        let first = mask.trailing_zeros();
        let expected = ORDER[usize::try_from(first).unwrap_or(0)];
        assert_eq!(violating(mask, now), Err(expected), "mask {mask:#b}");
    }
}

#[test]
fn the_root_check_runs_only_after_the_earlier_checks_pass() {
    let mut ledger = CounterfactualQuotaV1::new(limits(1, ROOMY, 100));
    let now = Instant::now();
    admit(&mut ledger, CLAIM, 1, now);
    let called = std::cell::Cell::new(false);
    let result = ledger.check_commit(ulid(PRINCIPAL), ulid(ACTOR), 1, ROOMY, now, || {
        called.set(true);
        true
    });
    assert_eq!(result, Err(ORDER[0]));
    assert!(!called.get());
}

#[test]
fn running_members_are_summed_per_principal() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    let now = Instant::now();
    assert_eq!(running(&ledger, 3), Ok(()));
    assert_eq!(running(&ledger, 4), Err(QuotaRefusalV1::Running));
    admit(&mut ledger, CLAIM, 2, now);
    assert_eq!(running(&ledger, 1), Ok(()));
    assert_eq!(running(&ledger, 2), Err(QuotaRefusalV1::Running));
    assert_eq!(ledger.check_running(ulid(OTHER_PRINCIPAL), 3), Ok(()));
}

#[test]
fn an_ended_member_and_an_ended_claim_free_their_slots() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    admit(&mut ledger, CLAIM, 3, Instant::now());
    assert_eq!(running(&ledger, 1), Err(QuotaRefusalV1::Running));
    ledger.member_ended(ulid(CLAIM), 0);
    assert_eq!(running(&ledger, 1), Ok(()));
    assert_eq!(running(&ledger, 2), Err(QuotaRefusalV1::Running));
    ledger.claim_ended(ulid(CLAIM));
    assert_eq!(running(&ledger, 3), Ok(()));
}

#[test]
fn a_member_ending_twice_frees_one_slot() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    admit(&mut ledger, CLAIM, 3, Instant::now());
    ledger.member_ended(ulid(CLAIM), 1);
    ledger.member_ended(ulid(CLAIM), 1);
    assert_eq!(running(&ledger, 1), Ok(()));
    assert_eq!(running(&ledger, 2), Err(QuotaRefusalV1::Running));
}

#[test]
fn each_member_has_its_own_bit() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    admit(&mut ledger, CLAIM, 3, Instant::now());
    ledger.member_ended(ulid(CLAIM), 0);
    ledger.member_ended(ulid(CLAIM), 2);
    assert_eq!(running(&ledger, 2), Ok(()));
    assert_eq!(running(&ledger, 3), Err(QuotaRefusalV1::Running));
}

#[test]
fn ending_an_unknown_claim_or_member_changes_nothing() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    admit(&mut ledger, CLAIM, 2, Instant::now());
    ledger.member_ended(ulid(OTHER_CLAIM), 0);
    ledger.claim_ended(ulid(OTHER_CLAIM));
    ledger.member_ended(ulid(CLAIM), 2);
    ledger.member_ended(ulid(CLAIM), 200);
    assert_eq!(running(&ledger, 2), Err(QuotaRefusalV1::Running));
    assert_eq!(running(&ledger, 1), Ok(()));
}

#[test]
fn a_member_count_beyond_the_word_opens_every_bit() {
    assert_eq!(all_members(0), 0);
    assert_eq!(all_members(16), 0xffff);
    assert_eq!(all_members(63), u64::MAX >> 1);
    assert_eq!(all_members(64), u64::MAX);
    assert_eq!(member_bit(63), 1 << 63);
    assert_eq!(member_bit(64), 0);
}

#[test]
fn the_host_ceiling_counts_every_claim_even_a_finished_one() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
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
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    assert_eq!(actor_root(&ledger, 2, 4), Ok(()));
    assert_eq!(actor_root(&ledger, 2, 3), Err(QuotaRefusalV1::ActorRoot));
    admit(&mut ledger, CLAIM, 2, Instant::now());
    assert_eq!(actor_root(&ledger, 2, 7), Ok(()));
    assert_eq!(actor_root(&ledger, 2, 6), Err(QuotaRefusalV1::ActorRoot));
    assert_eq!(ledger.check_actor_root(ulid(OTHER_ACTOR), 2, 4), Ok(()));
}

#[test]
fn a_single_fork_claim_keeps_no_room_for_an_ensemble_result() {
    let mut admitted = CounterfactualQuotaV1::new(SMALL);
    admit(&mut admitted, CLAIM, 1, Instant::now());
    let mut restored = CounterfactualQuotaV1::new(SMALL);
    restored.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 1), &[], false);
    for ledger in [admitted, restored] {
        assert_eq!(actor_root(&ledger, 1, 3), Ok(()));
        assert_eq!(actor_root(&ledger, 1, 2), Err(QuotaRefusalV1::ActorRoot));
    }
}

#[test]
fn a_written_result_lowers_the_actor_reservation() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    admit(&mut ledger, CLAIM, 2, Instant::now());
    ledger.member_ended(ulid(CLAIM), 0);
    assert_eq!(actor_root(&ledger, 1, 4), Ok(()));
    assert_eq!(actor_root(&ledger, 1, 3), Err(QuotaRefusalV1::ActorRoot));
    ledger.result_written(ulid(CLAIM));
    assert_eq!(actor_root(&ledger, 1, 3), Ok(()));
    assert_eq!(actor_root(&ledger, 1, 2), Err(QuotaRefusalV1::ActorRoot));
    let before = ledger.clone();
    ledger.result_written(ulid(OTHER_CLAIM));
    assert_eq!(ledger, before);
}

#[test]
fn an_ended_claim_keeps_no_room_for_a_result() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    admit(&mut ledger, CLAIM, 2, Instant::now());
    ledger.claim_ended(ulid(CLAIM));
    assert_eq!(actor_root(&ledger, 1, 2), Ok(()));
}

#[test]
fn a_known_claim_id_is_not_admitted_or_counted_twice() {
    let mut ledger = CounterfactualQuotaV1::new(limits(2, ROOMY, 100));
    let now = Instant::now();
    assert!(admit(&mut ledger, CLAIM, 1, now));
    let before = ledger.clone();
    assert!(!admit(&mut ledger, CLAIM, 2, now));
    assert_eq!(ledger, before);
    assert_eq!(commit(&ledger, 1, ROOMY, now), Ok(()));
}

#[test]
fn restoring_a_claim_counts_its_unwritten_members() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    assert!(ledger.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 3), &[1], false));
    assert_eq!(running(&ledger, 1), Ok(()));
    assert_eq!(running(&ledger, 2), Err(QuotaRefusalV1::Running));
    assert_eq!(actor_root(&ledger, 1, 5), Ok(()));
    assert_eq!(actor_root(&ledger, 1, 4), Err(QuotaRefusalV1::ActorRoot));
    assert!(ledger.windows.is_empty());
}

#[test]
fn restoring_a_terminal_claim_holds_no_member_but_still_fills_the_host() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    assert!(ledger.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 3), &[], true));
    assert_eq!(running(&ledger, 3), Ok(()));
    assert_eq!(actor_root(&ledger, 1, 2), Ok(()));
    ledger.restore_claim(ulid(OTHER_CLAIM), &record(PRINCIPAL, ACTOR, 1), &[], true);
    assert_eq!(
        ledger.check_host_ceiling(),
        Err(QuotaRefusalV1::HostCeiling)
    );
}

#[test]
fn restoring_every_member_ended_leaves_none_open() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    ledger.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 2), &[0, 1, 1], false);
    assert_eq!(running(&ledger, 3), Ok(()));
}

#[test]
fn restoring_a_known_claim_id_is_a_no_op() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    assert!(ledger.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 1), &[], false));
    let before = ledger.clone();
    assert!(!ledger.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 3), &[], true));
    assert_eq!(ledger, before);
}

#[test]
fn corrupt_claims_fill_the_host_and_nothing_else() {
    let mut ledger = CounterfactualQuotaV1::new(limits(2, 3, 3));
    ledger.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 1), &[], false);
    assert_eq!(ledger.check_host_ceiling(), Ok(()));
    assert!(ledger.restore_corrupt(ulid("01JFPPPPPPPPPPPPPPPPPPPPPP")));
    assert_eq!(ledger.check_host_ceiling(), Ok(()));
    assert!(ledger.restore_corrupt(ulid("01JFQQQQQQQQQQQQQQQQQQQQQQ")));
    assert_eq!(
        ledger.check_host_ceiling(),
        Err(QuotaRefusalV1::HostCeiling)
    );
    assert_eq!(running(&ledger, 2), Ok(()));
    assert_eq!(running(&ledger, 3), Err(QuotaRefusalV1::Running));
    assert_eq!(actor_root(&ledger, 1, 3), Ok(()));
    assert_eq!(actor_root(&ledger, 1, 2), Err(QuotaRefusalV1::ActorRoot));
    assert!(ledger.windows.is_empty());
}

#[test]
fn a_repeated_or_decoded_id_is_not_recorded_as_corrupt() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    assert!(ledger.restore_corrupt(ulid(OTHER_CLAIM)));
    assert!(!ledger.restore_corrupt(ulid(OTHER_CLAIM)));
    ledger.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 1), &[], false);
    assert!(!ledger.restore_corrupt(ulid(CLAIM)));
    assert_eq!(
        ledger.check_host_ceiling(),
        Err(QuotaRefusalV1::HostCeiling)
    );
}

#[test]
fn a_corrupt_id_is_not_recorded_as_a_decoded_claim() {
    let mut ledger = CounterfactualQuotaV1::new(SMALL);
    assert!(ledger.restore_corrupt(ulid(CLAIM)));
    assert!(!ledger.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 1), &[], false));
    assert!(!admit(&mut ledger, CLAIM, 1, Instant::now()));
    assert_eq!(running(&ledger, 3), Ok(()));
    assert!(ledger.windows.is_empty());
}

#[test]
fn ending_a_corrupt_id_leaves_the_ceiling_unchanged() {
    let mut ledger = CounterfactualQuotaV1::new(limits(2, 3, 1));
    ledger.restore_corrupt(ulid(CLAIM));
    let before = ledger.clone();
    ledger.member_ended(ulid(CLAIM), 0);
    ledger.claim_ended(ulid(CLAIM));
    assert_eq!(ledger, before);
    assert_eq!(
        ledger.check_host_ceiling(),
        Err(QuotaRefusalV1::HostCeiling)
    );
}

#[test]
fn a_corrupt_entry_changes_no_running_or_actor_root_answer() {
    let now = Instant::now();
    let mut ledger = CounterfactualQuotaV1::new(limits(2, 1, 100));
    ledger.restore_corrupt(ulid(CLAIM));
    assert_eq!(commit(&ledger, 1, 2, now), Ok(()));
    assert_eq!(commit(&ledger, 2, ROOMY, now), Err(QuotaRefusalV1::Running));
    assert_eq!(commit(&ledger, 1, 1, now), Err(QuotaRefusalV1::ActorRoot));
}

#[test]
fn an_existing_actor_root_skips_the_root_ceiling() {
    let ledger = CounterfactualQuotaV1::new(SMALL);
    let result = ledger.check_commit(
        ulid(PRINCIPAL),
        ulid(ACTOR),
        1,
        ROOMY,
        Instant::now(),
        || true,
    );
    assert_eq!(result, Ok(()));
}

const STRAY_BASE: u128 = 1_000;

fn with_strays(claims: u128, strays: u128) -> CounterfactualQuotaV1 {
    let mut ledger = CounterfactualQuotaV1::new(limits(2, 3, 4));
    for id in 1..=claims {
        ledger.restore_corrupt(Ulid::from(id));
    }
    for id in STRAY_BASE..STRAY_BASE + strays {
        ledger.restore_stray(Ulid::from(id));
    }
    ledger
}

#[test]
fn strays_take_one_slot_each_of_the_two_per_claim() {
    assert_eq!(with_strays(3, 0).check_host_ceiling(), Ok(()));
    assert_eq!(
        with_strays(4, 0).check_host_ceiling(),
        Err(QuotaRefusalV1::HostCeiling)
    );
    assert_eq!(
        with_strays(3, 1).check_host_ceiling(),
        Err(QuotaRefusalV1::HostCeiling)
    );
    assert_eq!(with_strays(2, 2).check_host_ceiling(), Ok(()));
    assert_eq!(
        with_strays(2, 3).check_host_ceiling(),
        Err(QuotaRefusalV1::HostCeiling)
    );
    assert_eq!(with_strays(0, 6).check_host_ceiling(), Ok(()));
    assert_eq!(
        with_strays(0, 7).check_host_ceiling(),
        Err(QuotaRefusalV1::HostCeiling)
    );
}

#[test]
fn a_known_stray_id_is_a_no_op() {
    let mut ledger = with_strays(1, 1);
    let before = ledger.clone();
    assert!(!ledger.restore_stray(Ulid::from(STRAY_BASE)));
    assert_eq!(ledger, before);
    assert!(ledger.restore_stray(Ulid::from(7_u128)));
    assert_ne!(ledger, before);
}

#[test]
fn a_stray_changes_no_running_or_actor_root_answer() {
    let now = Instant::now();
    let mut ledger = CounterfactualQuotaV1::new(limits(2, 1, 100));
    ledger.restore_stray(Ulid::from(1_u128));
    assert_eq!(commit(&ledger, 1, 2, now), Ok(()));
    assert_eq!(commit(&ledger, 2, ROOMY, now), Err(QuotaRefusalV1::Running));
    assert_eq!(commit(&ledger, 1, 1, now), Err(QuotaRefusalV1::ActorRoot));
}

#[test]
fn check_commit_answers_the_host_ceiling_between_running_and_the_root() {
    let now = Instant::now();
    let ledger = with_strays(2, 2);
    let full = with_strays(2, 3);
    assert_eq!(commit(&ledger, 1, ROOMY, now), Ok(()));
    assert_eq!(
        commit(&full, 1, ROOMY, now),
        Err(QuotaRefusalV1::HostCeiling)
    );
    let result = full.check_commit(ulid(PRINCIPAL), ulid(ACTOR), 1, 0, now, || false);
    assert_eq!(result, Err(QuotaRefusalV1::HostCeiling));
    assert_eq!(commit(&full, 4, ROOMY, now), Err(QuotaRefusalV1::Running));
}

#[test]
fn a_huge_ceiling_never_overflows() {
    let mut ledger = CounterfactualQuotaV1::new(limits(2, 3, usize::MAX));
    assert_eq!(ledger.check_host_ceiling(), Ok(()));
    ledger.restore_corrupt(Ulid::from(1_u128));
    ledger.restore_stray(Ulid::from(STRAY_BASE));
    assert_eq!(ledger.check_host_ceiling(), Ok(()));
    let mut half = CounterfactualQuotaV1::new(limits(2, 3, usize::MAX / 2 + 1));
    assert_eq!(half.check_host_ceiling(), Ok(()));
    half.restore_corrupt(Ulid::from(1_u128));
    half.restore_stray(Ulid::from(STRAY_BASE));
    assert_eq!(half.check_host_ceiling(), Ok(()));
}

#[test]
fn an_empty_ceiling_refuses_even_an_empty_ledger() {
    let ledger = CounterfactualQuotaV1::new(limits(2, 3, 0));
    assert_eq!(
        ledger.check_host_ceiling(),
        Err(QuotaRefusalV1::HostCeiling)
    );
}

#[test]
fn decoded_corrupt_and_stray_entries_share_one_boundary() {
    let mut ledger = CounterfactualQuotaV1::new(limits(2, 3, 4));
    ledger.restore_claim(ulid(CLAIM), &record(PRINCIPAL, ACTOR, 1), &[], false);
    ledger.restore_corrupt(ulid(OTHER_CLAIM));
    ledger.restore_stray(Ulid::from(STRAY_BASE));
    assert_eq!(ledger.check_host_ceiling(), Ok(()));
    ledger.restore_stray(Ulid::from(STRAY_BASE + 1));
    assert_eq!(ledger.check_host_ceiling(), Ok(()));
    ledger.restore_stray(Ulid::from(STRAY_BASE + 2));
    assert_eq!(
        ledger.check_host_ceiling(),
        Err(QuotaRefusalV1::HostCeiling)
    );
}

#[test]
fn a_zero_per_minute_limit_always_refuses() {
    let mut ledger = CounterfactualQuotaV1::new(limits(0, ROOMY, 100));
    let now = Instant::now();
    let full = Err(QuotaRefusalV1::PerMinute {
        retry_after: Duration::from_mins(1),
    });
    assert_eq!(commit(&ledger, 1, ROOMY, now), full);
    assert_eq!(
        commit(&ledger, 1, ROOMY, now + Duration::from_mins(2)),
        full
    );
    admit(&mut ledger, CLAIM, 1, now);
    assert_eq!(commit(&ledger, 1, ROOMY, now), full);
    assert_eq!(
        commit(&ledger, 1, ROOMY, now + Duration::from_mins(2)),
        full
    );
}

#[test]
fn members_beyond_the_word_are_counted_the_same_on_both_paths() {
    let mut ledger = CounterfactualQuotaV1::new(limits(2, 100, 100));
    admit(&mut ledger, CLAIM, 65, Instant::now());
    assert_eq!(running(&ledger, 36), Ok(()));
    assert_eq!(running(&ledger, 37), Err(QuotaRefusalV1::Running));
    let tight = CounterfactualQuotaV1::new(limits(2, 64, 100));
    assert_eq!(running(&tight, 65), Ok(()));
    assert_eq!(actor_root(&ledger, 65, 131), Ok(()));
    assert_eq!(actor_root(&ledger, 65, 130), Err(QuotaRefusalV1::ActorRoot));
}
