use super::*;
use crate::executor::counterfactual::records::{
    ConsentRefsV1, CounterfactualKindV1, EventRefV1, ParentCutV1, RoomRevisionRefV1,
};

const CLAIM: &str = "01JFKKKKKKKKKKKKKKKKKKKKKK";
const OTHER_CLAIM: &str = "01JFLLLLLLLLLLLLLLLLLLLLLL";
const ACTOR: &str = "01JFBBBBBBBBBBBBBBBBBBBBBB";
const OTHER_ACTOR: &str = "01JFCCCCCCCCCCCCCCCCCCCCCC";
const CHILD: &str = "01JFMMMMMMMMMMMMMMMMMMMMMM";
const OTHER_CHILD: &str = "01JFNNNNNNNNNNNNNNNNNNNNNN";

fn ulid(text: &str) -> Ulid {
    Ulid::from_string(text).unwrap_or_default()
}

fn timeline(text: &str) -> TimelineId {
    TimelineId::from_ulid(ulid(text))
}

fn operation(claim: &str, member: u8) -> ErasureReferenceV1 {
    ErasureReferenceV1::from_digest(fork_operation(ulid(claim), member))
}

fn record(actor: &str, members: u8) -> ClaimRecordV1 {
    ClaimRecordV1 {
        kind: CounterfactualKindV1::Ensemble,
        principal_id: ulid(ACTOR),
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

type Receipts = Vec<(ErasureReferenceV1, TimelineId)>;

fn lookup_in(
    receipts: Receipts,
    calls: &mut Vec<ErasureReferenceV1>,
) -> impl FnMut(ErasureReferenceV1) -> Result<Option<TimelineId>, ()> + '_ {
    move |operation| {
        calls.push(operation);
        Ok(receipts
            .iter()
            .find(|(known, _)| *known == operation)
            .map(|(_, child)| *child))
    }
}

#[test]
fn actor_root_is_the_first_sixteen_bytes_of_the_derived_key() {
    let actor = ulid(ACTOR);
    let key = blake3::derive_key(
        "pigloros gateway counterfactual results v1",
        &actor.to_bytes(),
    );
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&key[..16]);
    assert_eq!(
        actor_results_root(actor),
        TimelineId::from_ulid(Ulid::from_bytes(bytes))
    );
}

#[test]
fn the_set_lists_every_results_root_and_fork_timeline() {
    let mut set = CounterfactualTimelinesV1::default();
    set.insert_actor(ulid(ACTOR));
    let fork = TimelineId::from_ulid(ulid(OTHER_ACTOR));
    set.insert_member(ulid(ACTOR), 0, fork);
    assert_eq!(
        set.timelines().collect::<Vec<_>>(),
        [actor_results_root(ulid(ACTOR)), fork]
    );
}

#[test]
fn actor_roots_differ_per_actor() {
    assert_ne!(
        actor_results_root(ulid(ACTOR)),
        actor_results_root(ulid(OTHER_ACTOR))
    );
}

#[test]
fn rebuild_of_nothing_is_empty() {
    let mut calls = Vec::new();
    let set = CounterfactualTimelinesV1::rebuild([], lookup_in(Vec::new(), &mut calls));
    assert_eq!(set, Ok(CounterfactualTimelinesV1::default()));
    assert!(calls.is_empty());
}

#[test]
fn rebuild_looks_up_every_member_of_a_readable_claim() {
    let mut calls = Vec::new();
    let receipts = vec![
        (operation(CLAIM, 0), timeline(CHILD)),
        (operation(CLAIM, 2), timeline(OTHER_CHILD)),
    ];
    let claim = RebuildClaimV1::readable(ulid(CLAIM), &record(ACTOR, 3));
    let set = CounterfactualTimelinesV1::rebuild([claim], lookup_in(receipts, &mut calls))
        .unwrap_or_default();
    assert_eq!(
        calls,
        vec![
            operation(CLAIM, 0),
            operation(CLAIM, 1),
            operation(CLAIM, 2)
        ]
    );
    assert_eq!(set.member(ulid(CLAIM), 0), Some(timeline(CHILD)));
    assert_eq!(set.member(ulid(CLAIM), 1), None);
    assert_eq!(set.member(ulid(CLAIM), 2), Some(timeline(OTHER_CHILD)));
    assert_eq!(set.member(ulid(OTHER_CLAIM), 0), None);
    assert!(set.contains(actor_results_root(ulid(ACTOR))));
}

#[test]
fn rebuild_looks_up_sixteen_members_of_a_corrupt_claim() {
    let mut calls = Vec::new();
    let receipts = vec![(operation(CLAIM, 15), timeline(CHILD))];
    let set = CounterfactualTimelinesV1::rebuild(
        [RebuildClaimV1::corrupt(ulid(CLAIM))],
        lookup_in(receipts, &mut calls),
    )
    .unwrap_or_default();
    assert_eq!(calls.len(), 16);
    assert_eq!(calls.first(), Some(&operation(CLAIM, 0)));
    assert_eq!(calls.last(), Some(&operation(CLAIM, 15)));
    assert_eq!(set.member(ulid(CLAIM), 15), Some(timeline(CHILD)));
    assert!(!set.contains(actor_results_root(ulid(ACTOR))));
}

#[test]
fn rebuild_reads_the_claims_of_several_actors() {
    let mut calls = Vec::new();
    let claims = [
        RebuildClaimV1::readable(ulid(CLAIM), &record(ACTOR, 2)),
        RebuildClaimV1::readable(ulid(OTHER_CLAIM), &record(OTHER_ACTOR, 2)),
    ];
    let set = CounterfactualTimelinesV1::rebuild(claims, lookup_in(Vec::new(), &mut calls))
        .unwrap_or_default();
    assert_eq!(calls.len(), 4);
    assert!(set.contains(actor_results_root(ulid(ACTOR))));
    assert!(set.contains(actor_results_root(ulid(OTHER_ACTOR))));
}

#[test]
fn rebuild_stops_at_the_first_lookup_error() {
    let mut seen = 0_u32;
    let claims = [
        RebuildClaimV1::readable(ulid(CLAIM), &record(ACTOR, 3)),
        RebuildClaimV1::readable(ulid(OTHER_CLAIM), &record(ACTOR, 3)),
    ];
    let set = CounterfactualTimelinesV1::rebuild(claims, |_| {
        seen += 1;
        if seen == 2 {
            Err("unreadable")
        } else {
            Ok(None)
        }
    });
    assert_eq!(set, Err("unreadable"));
    assert_eq!(seen, 2);
}

#[test]
fn a_child_and_an_actor_root_are_members_but_other_timelines_are_not() {
    let mut set = CounterfactualTimelinesV1::default();
    assert!(!set.contains(timeline(CHILD)));
    set.insert_member(ulid(CLAIM), 0, timeline(CHILD));
    set.insert_actor(ulid(ACTOR));
    assert!(set.contains(timeline(CHILD)));
    assert!(set.contains(actor_results_root(ulid(ACTOR))));
    assert!(!set.contains(timeline(OTHER_CHILD)));
    assert!(!set.contains(actor_results_root(ulid(OTHER_ACTOR))));
}

#[test]
fn the_derived_actor_root_is_a_member_without_an_insert() {
    let set = CounterfactualTimelinesV1::default();
    let root = actor_results_root(ulid(ACTOR));
    assert!(set.contains_for_actor(root, ulid(ACTOR)));
    assert!(!set.contains_for_actor(root, ulid(OTHER_ACTOR)));
    assert!(!set.contains(root));
}

#[test]
fn the_set_answers_for_an_actor_with_a_recorded_child() {
    let mut set = CounterfactualTimelinesV1::default();
    set.insert_member(ulid(CLAIM), 1, timeline(CHILD));
    assert!(set.contains_for_actor(timeline(CHILD), ulid(OTHER_ACTOR)));
    assert!(!set.contains_for_actor(timeline(OTHER_CHILD), ulid(OTHER_ACTOR)));
}
