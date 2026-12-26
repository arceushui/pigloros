use std::{fmt::Debug, io::Write as _, pin::pin, sync::Arc, time::Duration};

use pos_core::Seq;

use super::*;
use crate::executor::counterfactual::{
    claim_consents::{current_pin, RoomParticipantsV1},
    claim_ports::{store::GatewayClaimStoreV1, StoredClaimV1},
    claim_records::ParentCheckV1,
    claim_run::{ClaimStorePortsV1, WriteRefusalV1},
    member_run::GuardFailureV1,
    records::{
        ClaimRecordV1, ConsentRefsV1, CounterfactualKindV1, EventRefV1, ParentCutV1,
        RoomRevisionRefV1,
    },
    worker::ConsentStopV1,
};

/// A room that is not there, so only the consents are checked.
const UNLISTED: RoomParticipantsV1 = RoomParticipantsV1::Unavailable;

fn must<T, E: Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        drop(writeln!(
            std::io::stderr().lock(),
            "fixture failure: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("{error:?}")))
    })
}

fn claim(actor: EntityId, refs: [&Value; 2]) -> ClaimRecordV1 {
    let consent = |value: &Value| must(Ulid::from_string(value.as_str().unwrap_or_default()));
    ClaimRecordV1 {
        kind: CounterfactualKindV1::Fork,
        principal_id: Ulid::from(3_u128),
        actor_entity_id: actor.inner(),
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
            room: consent(refs[0]),
            grant: consent(refs[1]),
        },
        member_count: 1,
        request_content_ref: EventRefV1 {
            timeline_id: Ulid::from(10_u128),
            event_id: Ulid::from(11_u128),
        },
        mode_profile_digest: [0x4c; 32],
    }
}

/// A Gateway over a Local store provisioned with three consents.
struct Consented {
    gateway: Gateway,
    app: Router,
    _directory: tempfile::TempDir,
}

fn consented_world() -> Consented {
    let directory = must(tempfile::tempdir());
    let path = must(sqlite_path(&directory));
    must(bind_local(&path));
    let provision = must(consented_provision());
    let (gateway, app) = must(consented_gateway(&path, &provision));
    Consented {
        gateway,
        app,
        _directory: directory,
    }
}

async fn consent_refs(app: &Router, actor: EntityId) -> [Value; 3] {
    let session = must(session_of(app, actor).await);
    [0, 1, 2].map(|index| session["consents"][index]["consent_ref"].clone())
}

/// `record` with a consent Timeline head one past the one it was read at.
fn ahead_of(mut record: GatewayAuthorityRecordV1) -> GatewayAuthorityRecordV1 {
    let consented = must(record.consented.as_mut().ok_or("consent-bound chains"));
    consented.head = Seq::from_u64(consented.head.as_u64() + 1);
    record
}

#[tokio::test]
async fn a_revocation_stops_only_the_claims_that_name_the_consent() {
    let world = consented_world();
    let actor = must(actor());
    let refs = consent_refs(&world.app, actor).await;
    let named = claim(actor, [&refs[0], &refs[1]]);
    let other = claim(actor, [&refs[0], &refs[2]]);
    assert_eq!(
        world.gateway.claimed_consent_stop(&named, &UNLISTED).await,
        Ok(None)
    );
    let revoked = revoke_with(&world.app, actor, &refs[1], "revoke-signals").await;
    assert_eq!(must(revoked).0, StatusCode::CREATED);
    assert_eq!(
        world.gateway.claimed_consent_stop(&named, &UNLISTED).await,
        Ok(Some(ConsentStopV1::Revoked))
    );
    assert_eq!(
        world.gateway.claimed_consent_stop(&other, &UNLISTED).await,
        Ok(None)
    );
    // A store that no longer reads cannot prove the pin current.
    must(world.gateway.shutdown().await);
    assert_eq!(
        world.gateway.claimed_consent_stop(&named, &UNLISTED).await,
        Err(WriteRefusalV1::Refused)
    );
    drop(world);
}

/// The consent check of the ports of one claim, before and after `consent` is
/// revoked.
async fn assert_port_stops(
    mut ports: GatewayClaimStoreV1<'_>,
    app: &Router,
    actor: EntityId,
    consent: &Value,
) {
    assert_eq!(ports.consent_stop().await, Ok(None));
    let revoked = revoke_with(app, actor, consent, "revoke-signals").await;
    assert_eq!(must(revoked).0, StatusCode::CREATED);
    let stopped = Ok(Some(ConsentStopV1::Revoked));
    assert_eq!(ports.consent_stop().await, stopped);
}

#[tokio::test]
async fn the_claim_store_ports_answer_from_the_claimed_consents() {
    let world = consented_world();
    let actor = must(actor());
    let refs = consent_refs(&world.app, actor).await;
    let stored = Arc::new(StoredClaimV1 {
        claim_event_id: Ulid::from(12_u128),
        entity: actor,
        record: claim(actor, [&refs[0], &refs[1]]),
    });
    assert_port_stops(
        GatewayClaimStoreV1::new(&world.gateway, stored, ParentCheckV1::Skip),
        &world.app,
        actor,
        &refs[1],
    )
    .await;
    must(world.gateway.shutdown().await);
    drop(world);
}

/// No revocation commits while the consents are read.
#[tokio::test]
async fn the_check_waits_for_an_exclusive_authority_fence() {
    let world = consented_world();
    let actor = must(actor());
    let refs = consent_refs(&world.app, actor).await;
    let named = claim(actor, [&refs[0], &refs[1]]);
    // Bring the pin current first, so that only the read needs the fence.
    assert_eq!(
        world.gateway.claimed_consent_stop(&named, &UNLISTED).await,
        Ok(None)
    );
    let authorization = must(
        world
            .gateway
            .authorization
            .as_deref()
            .ok_or("an authorizer"),
    );
    let fence = authorization.exclusive_fence().await;
    // The check borrows the Gateway, so it ends before the shutdown.
    {
        let mut check = pin!(world.gateway.claimed_consent_stop(&named, &UNLISTED));
        let early = tokio::time::timeout(Duration::from_millis(500), &mut check).await;
        assert!(early.is_err());
        drop(fence);
        assert_eq!(check.await, Ok(None));
    }
    must(world.gateway.shutdown().await);
    drop(world);
}

/// The refusal of a member guard, or nothing for a guard that was taken.
async fn guard_answer(world: &Consented, record: &ClaimRecordV1) -> Result<(), GuardFailureV1> {
    world
        .gateway
        .guard_member_step(record, &UNLISTED)
        .await
        .map(drop)
}

#[tokio::test]
async fn a_member_guard_holds_the_fence_until_it_is_dropped() {
    let world = consented_world();
    let actor = must(actor());
    let refs = consent_refs(&world.app, actor).await;
    let named = claim(actor, [&refs[0], &refs[1]]);
    let guard = must(world.gateway.guard_member_step(&named, &UNLISTED).await);
    let authorization = must(
        world
            .gateway
            .authorization
            .as_deref()
            .ok_or("an authorizer"),
    );
    {
        let mut revocation = pin!(authorization.exclusive_fence());
        let blocked = tokio::time::timeout(Duration::from_millis(500), &mut revocation)
            .await
            .is_err();
        assert!(blocked);
        drop(guard);
        drop(revocation.await);
    }
    must(world.gateway.shutdown().await);
    drop(world);
}

#[tokio::test]
async fn a_member_guard_is_refused_with_the_stop_and_keeps_no_fence() {
    let world = consented_world();
    let actor = must(actor());
    let refs = consent_refs(&world.app, actor).await;
    let named = claim(actor, [&refs[0], &refs[1]]);
    let mut unknown = named.clone();
    unknown.consent_refs.grant = Ulid::from(99_u128);
    assert_eq!(
        guard_answer(&world, &unknown).await,
        Err(GuardFailureV1::Consent(ConsentStopV1::NotFound))
    );
    let revoked = revoke_with(&world.app, actor, &refs[1], "revoke-signals").await;
    assert_eq!(must(revoked).0, StatusCode::CREATED);
    assert_eq!(
        guard_answer(&world, &named).await,
        Err(GuardFailureV1::Consent(ConsentStopV1::Revoked))
    );
    let authorization = must(
        world
            .gateway
            .authorization
            .as_deref()
            .ok_or("an authorizer"),
    );
    let released = tokio::time::timeout(Duration::from_secs(5), authorization.exclusive_fence())
        .await
        .is_ok();
    assert!(released);
    // A store that no longer reads cannot prove the pin current.
    must(world.gateway.shutdown().await);
    assert_eq!(
        guard_answer(&world, &named).await,
        Err(GuardFailureV1::StalePin)
    );
    drop(world);
}

/// A store record ahead of the pin, or one that did not read, proves no pin.
#[tokio::test]
async fn a_pin_the_store_is_ahead_of_is_not_current() {
    let world = consented_world();
    let authorization = must(
        world
            .gateway
            .authorization
            .as_deref()
            .ok_or("an authorizer"),
    );
    // The pin holds no consents until it is first brought current.
    must(world.gateway.bring_current(authorization).await);
    let read = must(world.gateway.source_record(authorization).await);
    let record = must(read.ok_or("a store record"));
    let ahead = ahead_of(record.clone());
    assert!(current_pin(authorization, Ok(Some(record))).is_some());
    assert!(current_pin(authorization, Ok(Some(ahead))).is_none());
    let unread = Err(crate::GatewayAuthorizationError::AuthorityUnavailable);
    assert!(current_pin(authorization, unread).is_none());
    must(world.gateway.shutdown().await);
    drop(world);
}
