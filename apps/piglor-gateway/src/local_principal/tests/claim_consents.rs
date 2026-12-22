use pos_core::Seq;

use super::*;
use crate::executor::counterfactual::{
    claim_consents::current_pin,
    claim_run::WriteRefusalV1,
    records::{
        ClaimRecordV1, ConsentRefsV1, CounterfactualKindV1, EventRefV1, ParentCutV1,
        RoomRevisionRefV1,
    },
    worker::ConsentStopV1,
};

fn claim(actor: EntityId, refs: [&Value; 2]) -> TestResult<ClaimRecordV1> {
    let consent = |value: &Value| Ulid::from_string(value.as_str().unwrap_or_default());
    Ok(ClaimRecordV1 {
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
            room: consent(refs[0])?,
            grant: consent(refs[1])?,
        },
        member_count: 1,
        request_content_ref: EventRefV1 {
            timeline_id: Ulid::from(10_u128),
            event_id: Ulid::from(11_u128),
        },
        mode_profile_digest: [0x4c; 32],
    })
}

#[tokio::test]
async fn a_revocation_stops_only_the_claims_that_name_the_consent() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = sqlite_path(&directory)?;
    bind_local(&path)?;
    let actor = actor()?;
    let (gateway, app) = consented_gateway(&path, &consented_provision()?)?;
    let session = session_of(&app, actor).await?;
    let refs = [0, 1, 2].map(|index| session["consents"][index]["consent_ref"].clone());
    let named = claim(actor, [&refs[0], &refs[1]])?;
    let other = claim(actor, [&refs[0], &refs[2]])?;
    assert_eq!(gateway.claimed_consent_stop(&named).await, Ok(None));
    let (recorded, _) = revoke_with(&app, actor, &refs[1], "revoke-signals").await?;
    assert_eq!(recorded, StatusCode::CREATED);
    assert_eq!(
        gateway.claimed_consent_stop(&named).await,
        Ok(Some(ConsentStopV1::Revoked))
    );
    assert_eq!(gateway.claimed_consent_stop(&other).await, Ok(None));
    // A store that no longer reads cannot prove the pin current.
    gateway.shutdown().await?;
    assert_eq!(
        gateway.claimed_consent_stop(&named).await,
        Err(WriteRefusalV1::Refused)
    );
    drop(gateway);
    drop(app);
    Ok(())
}

/// A store record ahead of the pin, or one that did not read, proves no pin.
#[tokio::test]
async fn a_pin_the_store_is_ahead_of_is_not_current() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = sqlite_path(&directory)?;
    bind_local(&path)?;
    let (gateway, app) = consented_gateway(&path, &consented_provision()?)?;
    let authorization = gateway.authorization.as_deref().ok_or("an authorizer")?;
    let record = gateway.source_record(authorization).await?;
    let mut ahead = record.clone().ok_or("a store record")?;
    let consented = ahead.consented.as_mut().ok_or("consent-bound chains")?;
    consented.head = Seq::from_u64(consented.head.as_u64() + 1);
    assert!(current_pin(authorization, Ok(record)).is_some());
    assert!(current_pin(authorization, Ok(Some(ahead))).is_none());
    let unread = Err(crate::GatewayAuthorizationError::AuthorityUnavailable);
    assert!(current_pin(authorization, unread).is_none());
    gateway.shutdown().await?;
    drop(gateway);
    drop(app);
    Ok(())
}
