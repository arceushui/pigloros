//! A Subject Export around a real erasure and a restart, on `SQLite`: the
//! `ensemble` member and the counterfactual Timelines a crash left behind.

use std::sync::Arc;

use pos_core::{
    counterfactual_requests_timeline, CanonicalBytes, EventDraft, Kind, Seq, TimelineId,
};

use super::acceptance::payload_class;
use super::*;
use crate::counterfactual_service;
use crate::executor::counterfactual::{
    claim_ports::store::tests::{append_event, content, record},
    commit::{ACTOR_ROOT_NAME, CONTENT_EVENT_TYPE},
    host::{open_requests_timeline, REQUEST_EVENT_TYPE},
    records::{fork_operation, ClaimRecordV1, CounterfactualKindV1, EventRefV1, ParentCutV1},
    timelines::actor_results_root,
};
use crate::local_principal::{LocalConsentDraftV1, LocalConsentGrantDraftV1};

/// The export operations and both erasure operations.
const EXPORTING: [GatewayOperationV1; 6] = [
    GatewayOperationV1::CREATE_EXPORT,
    GatewayOperationV1::READ_EXPORT,
    GatewayOperationV1::READ_EXPORT_MEMBER,
    GatewayOperationV1::READ_SESSION,
    GatewayOperationV1::REQUEST_ERASURE,
    GatewayOperationV1::READ_ERASURE,
];

/// A Local erasure world whose Principal binds one consent of the actor that
/// permits an export.
fn exporting_world() -> TestResult<World> {
    ServeMode::Local.provisioned(&LocalPrincipalProvisionV1::try_new_with_consent(
        &principal()?,
        [actor()?, other_actor()?],
        EXPORTING,
        Some(&LocalConsentDraftV1 {
            subject: actor()?,
            grantee: actor()?,
            grants: vec![LocalConsentGrantDraftV1 {
                purpose: "operation".to_owned(),
                data_categories: vec!["export".to_owned()],
                export_permitted: true,
                fork_permitted: false,
            }],
        }),
    )?)
}

/// The Timelines a counterfactual run left in a store.
struct Run {
    factual: TimelineId,
    root: TimelineId,
    forks: Vec<TimelineId>,
}

/// Write the actor's factual root and its results root with one content Event,
/// then, when `claimed`, an Ensemble claim of three members and their Forks,
/// with no result, no marker and no set update.
fn seed_run(world: &World, claimed: bool) -> TestResult<Run> {
    let credentials = world.credentials("seed", &SIGNER_SEED, &[])?;
    let erasure = LocalErasureServeV1::for_serve(Some(world.inputs(&credentials)))?;
    let mut host = world.host(erasure.composition())?;
    let actor = actor()?;
    let factual = host
        .command_sender()?
        .create_owned_timeline("factual", actor)?
        .id();
    let note = EventDraft::new(actor, Kind::new("note"), CanonicalBytes::from_static(b"n"));
    host.command_sender()?.append(factual, &[note])?;
    open_requests_timeline(&mut host).map_err(|error| format!("{error:?}"))?;
    let root = actor_results_root(actor.inner(), 1);
    host.command_sender()?
        .create_owned_root_with_id(root, ACTOR_ROOT_NAME, actor)?;
    let payload = content()
        .to_payload()
        .map_err(|error| format!("{error:?}"))?;
    let content_event = append_event(&mut host, root, CONTENT_EVENT_TYPE, payload);
    let mut forks = Vec::new();
    if claimed {
        let claim = ClaimRecordV1 {
            kind: CounterfactualKindV1::Ensemble,
            actor_entity_id: actor.inner(),
            parent_cut: ParentCutV1 {
                timeline_id: factual.inner(),
                seq: 1,
            },
            member_count: 3,
            request_content_ref: EventRefV1 {
                timeline_id: root.inner(),
                event_id: content_event.inner(),
            },
            ..record(content_event)
        };
        let payload = claim.to_payload().map_err(|error| format!("{error:?}"))?;
        let requests = counterfactual_requests_timeline();
        let claim_event = append_event(&mut host, requests, REQUEST_EVENT_TYPE, payload).inner();
        for member in 0..3 {
            let operation = ErasureReferenceV1::from_digest(fork_operation(claim_event, member));
            let child = host.command_sender()?.fork_timeline_identified(
                operation,
                factual,
                Seq::from_u64(1),
                "member",
            )?;
            forks.push(child.id());
        }
    }
    drop(host);
    Ok(Run {
        factual,
        root,
        forks,
    })
}

/// Run the startup rebuild, as every serve does before it listens.
async fn rebuilt(served: &Served) -> TestResult {
    counterfactual_service::start(&served.gateway, false, Arc::default())
        .await?
        .stop()
        .await;
    Ok(())
}

/// The first page of the export `id`.
async fn page(served: &Served, id: &str) -> TestResult<Value> {
    let actor = actor()?;
    let uri = format!("/v1/me/exports/{id}");
    let answer = served.send("GET", &uri, actor, None, None).await?;
    assert_eq!(answer.status, StatusCode::OK);
    answer.json()
}

/// Create an export of `include` under `key`, and its ID and first page.
async fn exported(served: &Served, key: &str, include: &[&str]) -> TestResult<(String, Value)> {
    let actor = actor()?;
    let body = json!({
        "schema_version": 1,
        "include": include,
        "external_copy_acknowledged": true,
    });
    let created = served
        .send("POST", "/v1/me/exports", actor, Some(key), Some(body))
        .await?;
    assert_eq!(created.status, StatusCode::ACCEPTED);
    let receipt = created.json()?;
    let id = receipt["request_id"].as_str().ok_or("no export ID")?;
    let page = page(served, id).await?;
    Ok((id.to_owned(), page))
}

/// The class and state of every member of `page`.
fn members(page: &Value) -> TestResult<Vec<(String, String)>> {
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    Ok(page["members"]
        .as_array()
        .ok_or("no members")?
        .iter()
        .map(|member| (text(&member["class"]), text(&member["state"])))
        .collect())
}

fn member(class: &str, state: &str) -> (String, String) {
    (class.to_owned(), state.to_owned())
}

/// The members of an export of `events` and `ensemble` whose two data members
/// are in `state`.
fn both_members(state: &str) -> [(String, String); 3] {
    [
        member("repro-manifest", "none"),
        member("events", state),
        member("ensemble", state),
    ]
}

/// Forks a crash left out of the set are no member and no client Timeline after
/// the startup rebuild. The subject's erasure freezes them all and degrades the
/// `ensemble` member, and after a restart they are still left out.
#[tokio::test]
async fn an_erasure_takes_the_ensemble_and_a_restart_keeps_the_forks_out() -> TestResult {
    let world = exporting_world()?;
    let run = seed_run(&world, true)?;
    let (served, driver) = Served::over(world, ServeMode::Local, compiled())?;
    let hidden =
        |served: &Served, fork: &TimelineId| served.gateway.client_timeline(*fork).is_err();
    assert!(!run.forks.iter().any(|fork| hidden(&served, fork)));
    rebuilt(&served).await?;
    assert!(run.forks.iter().all(|fork| hidden(&served, fork)));
    let (before, first) = exported(&served, "before", &["events", "ensemble"]).await?;
    assert_eq!(first["state"], "exported");
    assert_eq!(members(&first)?, both_members("none"));

    let actor = actor()?;
    let admitted = served
        .request(actor, "erasure-1", "private-subject-data")
        .await?;
    assert_eq!(admitted.status, StatusCode::ACCEPTED);
    let id = erasure_id(actor, "erasure-1")?.to_string();
    let observed = served.receipted(actor, &id).await?;
    let last = observed.last().ok_or("no projection")?;
    // The factual root, the results root and the three Forks.
    assert_eq!(payload_class(last)?["required"], 5);
    let degraded = page(&served, &before).await?;
    assert_eq!(degraded["state"], "degraded");
    assert_eq!(
        members(&degraded)?[1..],
        both_members("evidence-missing")[1..]
    );
    let uri = format!("/v1/me/exports/{before}/members/2");
    let read = served.send("GET", &uri, actor, None, None).await?;
    assert_eq!(
        read.problem()?,
        (StatusCode::FORBIDDEN, "deleted".to_owned(), false)
    );

    let world = served.stop(driver).await?;
    let (served, driver) = Served::over(world, ServeMode::Local, compiled())?;
    rebuilt(&served).await?;
    assert!(run.forks.iter().all(|fork| hidden(&served, fork)));
    assert!(hidden(&served, &run.root));
    let (_, after) = exported(&served, "after", &["events", "ensemble"]).await?;
    assert_eq!(after["member_count"], 3);
    assert_eq!(members(&after)?, both_members("evidence-missing"));
    served.stop(driver).await?;
    Ok(())
}

/// A crash between the content Event and the claim leaves a results root no
/// claim names: after a restart it is no `events` member and no client
/// Timeline.
#[tokio::test]
async fn a_results_root_without_a_claim_stays_out_after_a_restart() -> TestResult {
    let world = exporting_world()?;
    let run = seed_run(&world, false)?;
    let (served, driver) = Served::over(world, ServeMode::Local, compiled())?;
    rebuilt(&served).await?;
    assert!(served.gateway.client_timeline(run.root).is_err());
    assert!(served.gateway.client_timeline(run.factual).is_ok());
    let (_, read) = exported(&served, "events", &["events"]).await?;
    assert_eq!(
        members(&read)?,
        [member("repro-manifest", "none"), member("events", "none")]
    );
    served.stop(driver).await?;
    Ok(())
}
