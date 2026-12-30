//! A store with as many root Timelines as it takes: what an erasure or a lost
//! key file leaves room for.

use super::*;
use crate::local_erasure_composition::tests::{erasure_world_provisioned, principal};
use crate::local_principal::{
    LocalConsentDraftV1, LocalConsentGrantDraftV1, LocalPrincipalProvisionV1,
};
use crate::MAX_TIMELINES;

/// The governance record that the host's rooms name.
const GOVERNANCE: &str = "01JC0GATEWAYW90G0VERN00001";

/// A host with resident keys whose actor may make rooms and Timelines, read
/// them and erase.
fn making_rooms() -> TestResult<Host> {
    let person = actor()?;
    let consent = LocalConsentDraftV1 {
        subject: person,
        grantee: person,
        grants: vec![LocalConsentGrantDraftV1 {
            purpose: "operation".to_owned(),
            data_categories: vec!["export".to_owned()],
            export_permitted: true,
            fork_permitted: false,
        }],
    };
    let provision = LocalPrincipalProvisionV1::try_new_provisioned(
        &principal()?,
        [person],
        [
            GatewayOperationV1::CREATE_TIMELINE,
            GatewayOperationV1::CREATE_SCENARIO_ROOM,
            GatewayOperationV1::READ_SCENARIO_ROOM,
            GatewayOperationV1::READ_SESSION,
            GatewayOperationV1::READ_EVENTS,
            GatewayOperationV1::CREATE_EXPORT,
            GatewayOperationV1::REQUEST_ERASURE,
            GatewayOperationV1::READ_ERASURE,
        ],
        Some(&consent),
        Some(EntityId::from_ulid(Ulid::from_string(GOVERNANCE)?)),
    )?;
    let world = erasure_world_provisioned(&provision, GatewayModeProfileIdV1::Local)?;
    let host = Host::hosting(world)?;
    host.command(&["switch-on", &host.world.fixture.path])?;
    Ok(host)
}

/// Ask for a new room of the actor under `key`.
async fn room(serving: &Serving, key: &str) -> TestResult<(StatusCode, Value)> {
    let (_, session) = call(&serving.app, "GET", "/v1/session", None).await?;
    let consent = session["consents"][0]["consent_ref"]
        .as_str()
        .ok_or("no consent_ref")?;
    let example: Value = serde_json::from_str(include_str!(
        "../../../../../contracts/gateway/v1/compatibility/examples/scenario-room-create.json"
    ))?;
    let mut body = example["request"]["body"].clone();
    body["descriptor"]["participants"][0]["entity_id"] = json!(actor()?.to_string());
    body["descriptor"]["governance_ref"] = json!(GOVERNANCE);
    body["descriptor"]["privacy_export_ref"] = json!(consent);
    let uri = "/v1/scenario-rooms";
    call_under(&serving.app, "POST", uri, Some(body), key).await
}

/// Ask for a new Timeline of the actor under `key`.
async fn timeline(serving: &Serving, key: &str) -> TestResult<(StatusCode, Value)> {
    let body = Some(json!({"name": "rooted"}));
    call_under(&serving.app, "POST", "/v1/timelines", body, key).await
}

/// The identifier of what `made` created.
fn created((status, answer): (StatusCode, Value)) -> TestResult<String> {
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    Ok(answer["id"].as_str().ok_or("no id")?.to_owned())
}

/// Require the refusal of a store that has no place for another root.
fn refused_as_full((status, answer): (StatusCode, Value)) {
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{answer}");
    assert_eq!(answer["code"], "resource-limit-exceeded", "{answer}");
}

/// Fill the store: a room, a Timeline and as many Timelines as it then takes.
/// Gives the uris that read the room and the first Timeline.
async fn filled(host: &Host) -> TestResult<[String; 2]> {
    let filling = {
        let serving = host.serve()?;
        let person = actor()?;
        serving.person_key(person).await?;
        let room_id = created(room(&serving, "old-room").await?)?;
        let first = created(timeline(&serving, "old-timeline").await?)?;
        // The host began with roots of its own, so it takes fewer than the limit.
        for made in 0..MAX_TIMELINES {
            let answer = timeline(&serving, &format!("fill-{made}")).await?;
            if answer.0 != StatusCode::CREATED {
                break;
            }
        }
        refused_as_full(timeline(&serving, "one-too-many").await?);
        refused_as_full(room(&serving, "room-too-many").await?);
        let counted = serving.gateway.store.root_count(MAX_TIMELINES).await;
        let roots = counted.map_err(|error| format!("{error:?}"))?;
        assert_eq!(roots, MAX_TIMELINES);
        serving.stop().await.map(|()| (room_id, first))
    };
    let (room_id, first) = filling?;
    Ok([
        format!("/v1/scenario-rooms/{room_id}/revisions/1"),
        format!("/v1/timelines/{first}/events"),
    ])
}

/// The old room and Timeline answer as erased ones, and a new room and a new
/// Timeline can be made.
async fn makes_anew(serving: &Serving, [old_room, old_timeline]: &[String; 2]) -> TestResult {
    let person = actor()?;
    serving.person_key(person).await?;
    for (uri, status) in [
        (old_room, StatusCode::GONE),
        (old_timeline, StatusCode::FORBIDDEN),
    ] {
        let (answered, answer) = call(&serving.app, "GET", uri, None).await?;
        assert_eq!(answered, status, "{uri}: {answer}");
        assert_eq!(answer["code"], "deleted", "{uri}: {answer}");
    }
    created(room(serving, "new-room").await?)?;
    created(timeline(serving, "new-timeline").await?)?;
    Ok(())
}

#[tokio::test]
async fn a_full_store_takes_new_rooms_and_timelines_after_an_erasure() -> TestResult {
    let host = making_rooms()?;
    let old = filled(&host).await?;
    let made = {
        let serving = host.serve()?;
        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        makes_anew(&serving, &old).await?;
        serving.stop().await
    };
    made?;
    Ok(())
}

#[tokio::test]
async fn a_full_store_takes_new_rooms_and_timelines_after_a_lost_key_file() -> TestResult {
    let host = making_rooms()?;
    let old = filled(&host).await?;
    fs::remove_file(host.key_file_path())?;
    host.command(&["start-again-without-old-file", &host.world.fixture.path])?;
    let made = {
        let serving = host.serve()?;
        makes_anew(&serving, &old).await?;
        serving.stop().await
    };
    made?;
    Ok(())
}
