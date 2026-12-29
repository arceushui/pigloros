//! A store that stops, loses a Fork or holds a damaged value while one read
//! runs, and a Gateway that knows no reader.

use axum::{http::StatusCode, Router};
use pos_core::{
    counterfactual_requests_timeline, decision_previews_timeline, ErasureProtectedOperationV1,
    TimelineId,
};
use rusqlite::Connection;
use serde_json::Value;

use super::{
    lab::{fork_timeline, lab, on_host, refusal_on, refused, LabV1, PlanV1, TestResult},
    refusals::{changed_between_commands, freeze, gated_after},
};

/// The numbers of the store commands of an ensemble read after which the gate
/// holds it.
const CLAIM: usize = 2;
const PINS: usize = 3;
const ROOM: usize = 4;
const PLANS: usize = 5;
const FIRST_FORK_BEGUN: usize = 7;
/// Those of a read without an ensemble, which looks for no claim.
const ALONE_PINS: usize = 2;
const ALONE_ROOM: usize = 3;

fn unavailable() -> (StatusCode, Value, Value) {
    refused(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily-unavailable",
        true,
    )
}

fn internal() -> (StatusCode, Value, Value) {
    refused(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal-safe-failure",
        false,
    )
}

fn gone() -> (StatusCode, Value, Value) {
    refused(StatusCode::GONE, "deleted", false)
}

/// What `uri` of `lab` answers when its store stops once the read's store
/// command number `command` ran.
async fn stopped_after(
    lab: &LabV1,
    uri: &str,
    command: usize,
) -> TestResult<(StatusCode, Value, Value)> {
    let (gate, app) = gated_after(lab, command);
    let stop = async {
        let stopped = lab.gateway.store.shutdown().await;
        stopped.map_err(|error| Box::<dyn std::error::Error>::from(format!("{error:?}")))
    };
    let answer = changed_between_commands(&gate, refusal_on(&app, uri), stop).await?;
    Ok(answer)
}

/// What the ensemble read of a new lab answers when the Fork of `member` is
/// erased once the read's store command number `command` ran.
async fn erased_after(member: u8, command: usize) -> TestResult<(StatusCode, Value, Value)> {
    let lab = lab(PlanV1::default()).await?;
    let fork = fork_timeline(&lab, member)?;
    let (gate, app) = gated_after(&lab, command);
    let uri = lab.uri();
    let erasure = freeze(&lab, fork);
    let answer = changed_between_commands(&gate, refusal_on(&app, &uri), erasure).await?;
    drop(lab);
    Ok(answer)
}

/// Change the lab's store as another process would, and let its host take the
/// change.
async fn write(lab: &LabV1, statement: &str, parameters: &[&str]) -> TestResult {
    let store = Connection::open(lab.path()?)?;
    let changed = store.execute(statement, rusqlite::params_from_iter(parameters))?;
    assert!(changed > 0, "{statement}");
    drop(store);
    // The host reads nothing over a store that another connection changed
    // until its next protected effect, which takes the new baseline.
    let parent = lab.parent;
    on_host(&lab.gateway, move |host| {
        host.command_sender()
            .and_then(|mut commands| {
                let read = ErasureProtectedOperationV1::Read;
                commands.with_protected_effect_fence(parent, read, &mut |_| {})
            })
            .map_err(|error| format!("{error:?}"))
    })
    .await
}

/// What `uri` of `lab` answers once `statement` damaged its store.
async fn refusal_after(
    lab: &LabV1,
    uri: &str,
    statement: &str,
    parameters: &[&str],
) -> TestResult<(StatusCode, Value, Value)> {
    write(lab, statement, parameters).await?;
    refusal_on(&lab.app, uri).await
}

#[tokio::test]
async fn a_store_that_stops_mid_read_is_unavailable() -> TestResult {
    // Before the room, before the plans and before the assigned values.
    for command in [PINS, ROOM, PLANS] {
        let lab = lab(PlanV1::default()).await?;
        let answer = stopped_after(&lab, &lab.uri(), command).await?;
        assert_eq!(answer, unavailable(), "after command {command}");
        drop(lab);
    }
    // Before the second decision, which then has no current revocations.
    let lab = lab(PlanV1::default()).await?;
    let answer = stopped_after(&lab, &lab.alone(), ALONE_ROOM).await?;
    assert_eq!(answer, unavailable());
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_fork_erased_mid_read_is_gone() -> TestResult {
    // Before the Forks are pinned, before the first one's Events are read and
    // before the second one is begun.
    for (member, command) in [(0, CLAIM), (0, FIRST_FORK_BEGUN), (1, FIRST_FORK_BEGUN)] {
        let answer = erased_after(member, command).await?;
        assert_eq!(answer, gone(), "member {member} after command {command}");
    }
    Ok(())
}

#[tokio::test]
async fn erased_requests_are_gone_before_the_ensemble_is_found() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let requests: TimelineId = counterfactual_requests_timeline();
    freeze(&lab, requests).await?;
    assert_eq!(refusal_on(&lab.app, &lab.uri()).await?, gone());
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_fork_record_that_cannot_be_read_is_unavailable() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let fork = fork_timeline(&lab, 0)?.to_string();
    let uri = lab.uri();
    let damage = "UPDATE counterfactual_forks SET generation = 'x' WHERE fork_id = ?1";
    let answer = refusal_after(&lab, &uri, damage, &[&fork]).await?;
    assert_eq!(answer, unavailable());
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_redaction_generation_out_of_range_is_unavailable() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let uri = lab.uri();
    let damage = "INSERT INTO erasure_redaction_generation (singleton, generation) \
                  VALUES (1, 9223372036854775807)";
    let answer = refusal_after(&lab, &uri, damage, &[]).await?;
    assert_eq!(answer, unavailable());
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_preview_without_its_binding_is_an_internal_failure() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let previews = decision_previews_timeline().to_string();
    let uri = lab.alone();
    let damage = "UPDATE gateway_mode_commit_epochs SET binding_epoch = 99 WHERE timeline_id = ?1";
    let answer = refusal_after(&lab, &uri, damage, &[&previews]).await?;
    assert_eq!(answer, internal());
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_damaged_room_is_an_internal_failure() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let (gate, app) = gated_after(&lab, ALONE_PINS);
    let uri = lab.alone();
    let damage = "UPDATE events SET payload = x'00' WHERE event_type = 'room.revision.v1'";
    let change = write(&lab, damage, &[]);
    let answer = changed_between_commands(&gate, refusal_on(&app, &uri), change).await?;
    assert_eq!(answer, internal());
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_gateway_that_knows_no_reader_reads_nothing() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let app: Router = lab.changed(|gateway| gateway.authorization_required = false);
    let unauthenticated = refused(StatusCode::UNAUTHORIZED, "unauthenticated", false);
    assert_eq!(refusal_on(&app, &lab.alone()).await?, unauthenticated);
    drop(lab);
    Ok(())
}
