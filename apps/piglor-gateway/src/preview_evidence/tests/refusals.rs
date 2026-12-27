//! Each refusal of the route.

use std::time::Duration;

use axum::{body::Body, http::Request, http::StatusCode, Router};
use pos_core::{EventId, GatewayRevisionKindV1, TimelineId};
use serde_json::{json, Value};
use tower::ServiceExt;
use ulid::Ulid;

use super::lab::{
    fork_timeline, lab, on_host, read_on, refusal_on, refused, without, LabV1, PlanV1, TestResult,
};
use crate::{
    decision_preview::tests::{permit, send, OTHER_ACTOR},
    executor::decision_preview::tests::{erase, interrupted},
    operation::ACTOR_ENTITY_HEADER,
    GatewayOperationV1,
};

/// A lab whose Forks never run.
async fn unrun(operations: Vec<GatewayOperationV1>) -> TestResult<LabV1> {
    lab(PlanV1 {
        operations,
        run: None,
        ..PlanV1::default()
    })
    .await
}

fn not_found() -> (StatusCode, Value, Value) {
    refused(StatusCode::NOT_FOUND, "not-found-or-unavailable", false)
}

/// The status `uri` answers the other actor of the Principal.
async fn status_of_other(app: &Router, uri: &str) -> TestResult<StatusCode> {
    let request = Request::builder()
        .header("host", "localhost")
        .header(ACTOR_ENTITY_HEADER, OTHER_ACTOR)
        .uri(uri)
        .body(Body::empty())?;
    Ok(app.clone().oneshot(request).await?.status())
}

#[tokio::test]
async fn a_request_that_names_no_evidence_is_refused() -> TestResult {
    let lab = unrun(super::lab::OPERATIONS.to_vec()).await?;
    let (alone, uri) = (lab.alone(), lab.uri());
    let zeros = "0".repeat(64);
    let reaction_cursor = format!("er1.{}.{}.{zeros}.0.0.1", lab.preview_id, lab.ensemble_id);
    let malformed = [
        "/v1/decision-previews/not-an-id/evidence".to_owned(),
        format!("{alone}?unknown=1"),
        format!("{alone}?ensemble_id"),
        format!("{alone}?ensemble_id=abc"),
        format!("{uri}&ensemble_id={}", lab.ensemble_id),
        format!("{alone}?cursor={reaction_cursor}"),
        format!("{alone}?knowledge_cursor=x"),
        format!("{uri}&cursor=x"),
        format!("{uri}&knowledge_cursor={reaction_cursor}"),
    ];
    for request in malformed {
        assert_eq!(
            refusal_on(&lab.app, &request).await?,
            refused(StatusCode::BAD_REQUEST, "invalid-request", false),
            "{request}"
        );
    }
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn evidence_that_is_not_the_actors_is_not_found() -> TestResult {
    let lab = unrun(super::lab::OPERATIONS.to_vec()).await?;
    let unknown = format!("/v1/decision-previews/{}/evidence", EventId::new());
    let no_ensemble = format!("{}?ensemble_id={}", lab.alone(), Ulid::generate());
    for request in [unknown, no_ensemble] {
        assert_eq!(
            refusal_on(&lab.app, &request).await?,
            not_found(),
            "{request}"
        );
    }
    for request in [lab.alone(), lab.uri()] {
        let status = status_of_other(&lab.app, &request).await?;
        assert_eq!(status, StatusCode::NOT_FOUND, "{request}");
    }
    // The Forks have not run yet.
    assert_eq!(
        refusal_on(&lab.app, &lab.uri()).await?,
        refused(StatusCode::CONFLICT, "counterfactual-incomplete", true)
    );
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn an_ensemble_without_a_complete_fork_is_incomplete_for_good() -> TestResult {
    let lab = lab(PlanV1 {
        run: Some(0),
        ..PlanV1::default()
    })
    .await?;
    assert_eq!(
        refusal_on(&lab.app, &lab.uri()).await?,
        refused(StatusCode::CONFLICT, "counterfactual-incomplete", false)
    );
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_preview_without_a_result_is_not_ready() -> TestResult {
    let lab = unrun(super::lab::OPERATIONS.to_vec()).await?;
    let (request, consent) = (lab.request.clone(), lab.consent);
    let second = on_host(&lab.gateway, move |host| {
        interrupted(host, &request, "interrupted", consent, None)
    })
    .await?;
    let waiting = format!("/v1/decision-previews/{second}/evidence");
    let not_ready = |retryable| refused(StatusCode::CONFLICT, "preview-not-ready", retryable);
    assert_eq!(refusal_on(&lab.app, &waiting).await?, not_ready(true));
    let elsewhere = format!("{waiting}?ensemble_id={}", lab.ensemble_id);
    assert_eq!(refusal_on(&lab.app, &elsewhere).await?, not_found());

    let preference = lab.request.preference.clone();
    on_host(&lab.gateway, move |host| {
        erase(host, GatewayRevisionKindV1::Preference, &preference)
            .map_err(|error| error.to_string())
    })
    .await?;
    lab.seamed
        .create_decision_preview(
            permit(&lab.seamed).await?,
            "interrupted",
            lab.request.clone(),
        )
        .await
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(refusal_on(&lab.app, &waiting).await?, not_ready(false));
    let degraded = lab.read(&lab.alone()).await?;
    assert_eq!(
        degraded["claims"]["replay_claim"],
        "unverifiable-artifacts-missing"
    );
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn each_grant_is_required_for_what_it_reads() -> TestResult {
    let lab = unrun(without(GatewayOperationV1::READ_PREVIEW_EVIDENCE)).await?;
    let (status, _, _) = refusal_on(&lab.app, &lab.alone()).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    drop(lab);

    let lab = unrun(without(GatewayOperationV1::READ_ENSEMBLE)).await?;
    lab.read(&lab.alone()).await?;
    let (status, _, _) = refusal_on(&lab.app, &lab.uri()).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn without_an_event_read_grant_the_forks_events_are_withheld() -> TestResult {
    let lab = lab(PlanV1 {
        operations: without(GatewayOperationV1::READ_EVENTS),
        ..PlanV1::default()
    })
    .await?;
    let answer = lab.read(&lab.uri()).await?;
    assert_eq!(
        answer["availability"]["withheld"],
        json!([
            {"member": "/reactions", "reason": "unauthorized"},
            {"member": "/knowledge", "reason": "unauthorized"},
        ])
    );
    assert_eq!(answer["reactions"], json!([]));
    assert_eq!(answer["knowledge"], json!([]));
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_revoked_consent_refuses_the_read() -> TestResult {
    let lab = unrun(super::lab::OPERATIONS.to_vec()).await?;
    let revocation = json!({"consent_ref": lab.consent.to_string()});
    let (status, _) = send(
        &lab.app,
        "POST",
        "/v1/me/consent-revocations",
        Some("revoke"),
        Some(&revocation),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    for request in [lab.alone(), lab.uri()] {
        assert_eq!(
            refusal_on(&lab.app, &request).await?,
            refused(StatusCode::FORBIDDEN, "revoked", false),
            "{request}"
        );
    }
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_read_over_a_limit_is_refused() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let narrow = lab.changed(|gateway| {
        gateway.counterfactual.evidence.declared_input_limit = 1;
    });
    assert_eq!(
        refusal_on(&narrow, &lab.uri()).await?,
        refused(StatusCode::CONFLICT, "resource-limit-exceeded", false)
    );
    let hurried = lab.changed(|gateway| {
        gateway.counterfactual.evidence.budget = Duration::ZERO;
    });
    for request in [lab.alone(), lab.uri()] {
        let (status, _, retryable) = refusal_on(&hurried, &request).await?;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{request}");
        assert_eq!(retryable, json!(true), "{request}");
    }
    drop(lab);
    Ok(())
}

async fn freeze(lab: &LabV1, timeline: TimelineId) -> TestResult {
    on_host(&lab.gateway, move |host| {
        host.freeze_timeline_for_test(timeline);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn an_erased_timeline_ends_the_ensemble_read() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let gone = refused(StatusCode::GONE, "deleted", false);
    freeze(&lab, fork_timeline(&lab, 0)?).await?;
    assert_eq!(refusal_on(&lab.app, &lab.uri()).await?, gone);

    freeze(&lab, lab.parent).await?;
    assert_eq!(refusal_on(&lab.app, &lab.uri()).await?, gone);
    let degraded = read_on(&lab.app, &lab.alone()).await?;
    assert_eq!(
        degraded["claims"]["replay_claim"],
        "unverifiable-artifacts-missing"
    );
    assert_eq!(
        degraded["availability"]["withheld"],
        json!([{"member": "/reactions", "reason": "deleted"}])
    );
    drop(lab);
    Ok(())
}
