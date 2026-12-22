use std::sync::Arc;

use pos_core::{Seq, TimelineId};
use pos_store::memory::MemoryStore;
use ulid::Ulid;

use super::*;
use crate::{
    authorization::{
        test_authorization_for, test_sourced_authorization_for, GatewayConsentRevocationV1,
        GatewayConsentV1,
    },
    executor::counterfactual::records::{
        ConsentRefsV1, CounterfactualKindV1, EventRefV1, ParentCutV1, RoomRevisionRefV1,
    },
};

const ACTOR: u128 = 0x52;
const ROOM: u128 = 21;
const GRANT: u128 = 22;

fn record(room: u128, grant: u128) -> ClaimRecordV1 {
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
        parent_cut: ParentCutV1 {
            timeline_id: Ulid::from(7_u128),
            seq: 9,
        },
        horizon_ticks: 10,
        profile_id: "deterministic-local-v1".to_owned(),
        profile_digest: [0x44; 32],
        trust_policy_digest: [0x45; 32],
        consent_refs: ConsentRefsV1 {
            room: Ulid::from(room),
            grant: Ulid::from(grant),
        },
        member_count: 1,
        request_content_ref: EventRefV1 {
            timeline_id: Ulid::from(10_u128),
            event_id: Ulid::from(11_u128),
        },
        mode_profile_digest: [0x4c; 32],
    }
}

fn consent(id: u128, revoked: bool) -> GatewayConsentV1 {
    let granted = GatewayConsentV1::new(
        EventId::from_ulid(Ulid::from(id)),
        EntityId::from_ulid(Ulid::from(ACTOR)),
        Seq::from_u64(1),
        false,
        true,
    );
    let revocation = GatewayConsentRevocationV1::new(EventId::new(), Seq::from_u64(4), None);
    if revoked {
        granted.revoked_by(revocation)
    } else {
        granted
    }
}

/// The stop of a claim naming `claimed` as its room and grant consents.
///
/// `subject` holds three consents: the room one, the grant one and a third.
/// `revoked` says which of them are revoked, in that order.
fn stop(subject: u128, revoked: [bool; 3], claimed: (u128, u128)) -> Option<ConsentStopV1> {
    let consents = GatewayConsentsV1::new(
        TimelineId::new(),
        Seq::from_u64(4),
        EntityId::from_ulid(Ulid::from(subject)),
        Vec::new(),
        vec![
            consent(ROOM, revoked[0]),
            consent(GRANT, revoked[1]),
            consent(23, revoked[2]),
        ],
    );
    stop_of(&consents, &record(claimed.0, claimed.1))
}

#[test]
fn standing_consents_stop_nothing_even_when_a_third_is_revoked() {
    assert_eq!(stop(ACTOR, [false, false, true], (ROOM, GRANT)), None);
    assert_eq!(stop(ACTOR, [false, true, false], (ROOM, ROOM)), None);
}

#[test]
fn revoking_either_claimed_consent_stops_the_claim() {
    let revoked = Some(ConsentStopV1::Revoked);
    assert_eq!(stop(ACTOR, [true, false, false], (ROOM, GRANT)), revoked);
    assert_eq!(stop(ACTOR, [false, true, false], (ROOM, GRANT)), revoked);
}

#[test]
fn a_missing_consent_outranks_a_revoked_one() {
    let not_found = Some(ConsentStopV1::NotFound);
    assert_eq!(stop(ACTOR, [true, false, false], (ROOM, 99)), not_found);
    assert_eq!(stop(ACTOR, [false, true, false], (99, GRANT)), not_found);
}

#[test]
fn a_grantee_who_is_not_the_subject_finds_no_consent() {
    let not_found = Some(ConsentStopV1::NotFound);
    assert_eq!(stop(1, [false, false, false], (ROOM, GRANT)), not_found);
}

async fn refusal(
    authorization: Option<GatewayAuthorization>,
) -> Result<Option<ConsentStopV1>, WriteRefusalV1> {
    let mut gateway = Gateway::new(Box::new(MemoryStore::default()));
    gateway.authorization = authorization.map(Arc::new);
    let answer = gateway.claimed_consent_stop(&record(ROOM, GRANT)).await;
    drop(gateway);
    answer
}

#[tokio::test]
async fn a_composition_that_cannot_prove_consents_is_refused() {
    let actor = EntityId::new();
    let refused = Err(WriteRefusalV1::Refused);
    assert_eq!(refusal(None).await, refused);
    assert_eq!(refusal(Some(test_authorization_for(actor))).await, refused);
    let unreadable = test_sourced_authorization_for(actor);
    assert_eq!(refusal(Some(unreadable)).await, refused);
}
