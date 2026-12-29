//! Each refusal of the route.

use std::{
    future::Future,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

use axum::{body::Body, http::Request, http::StatusCode, Router};
use pos_core::{EntityId, EventId, GatewayRevisionKindV1, TimelineId};
use pos_runtime::PreviewRevisionRefV1;
use serde_json::{json, Value};
use tower::ServiceExt;
use ulid::Ulid;

use super::{
    super::CommandGateV1,
    lab::{
        fork_timeline, lab, list, on_host, read_on, refusal_on, refused, without, LabV1, PlanV1,
        TestResult,
    },
    paging::redact,
};
use crate::{
    decision_preview::tests::{permit, send, OTHER_ACTOR},
    executor::decision_preview::tests::{actor, erase, interrupted},
    host_timelines::actor_results_root,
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

/// The status and problem code `uri` answers the other actor of the Principal.
async fn refusal_of_other(app: &Router, uri: &str) -> TestResult<(StatusCode, Value)> {
    let request = Request::builder()
        .header("host", "localhost")
        .header(ACTOR_ENTITY_HEADER, OTHER_ACTOR)
        .uri(uri)
        .body(Body::empty())?;
    let response = app.clone().oneshot(request).await?;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20).await?;
    let problem: Value = serde_json::from_slice(&body)?;
    Ok((status, problem["code"].clone()))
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
        format!("{alone}?&"),
        format!("{uri}&"),
        format!("{uri}&&knowledge_cursor=x"),
        // A Fork ordinal and a `Seq` no ensemble has.
        format!(
            "{uri}&cursor=er1.{}.{}.{zeros}.0.16.1",
            lab.preview_id, lab.ensemble_id
        ),
        format!(
            "{uri}&cursor=er1.{}.{}.{zeros}.0.0.0",
            lab.preview_id, lab.ensemble_id
        ),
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
        let refusal = refusal_of_other(&lab.app, &request).await?;
        let hidden = (StatusCode::NOT_FOUND, json!("not-found-or-unavailable"));
        assert_eq!(refusal, hidden, "{request}");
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
    assert_eq!(degraded["availability"]["withheld"], deleted_reactions());
    drop(lab);
    Ok(())
}

/// What an answer without an ensemble withholds once an input is erased.
fn deleted_reactions() -> Value {
    json!([{"member": "/reactions", "reason": "deleted"}])
}

/// Erase the revision `reference` of `kind` on the lab's host.
async fn erased(
    lab: &LabV1,
    kind: GatewayRevisionKindV1,
    reference: PreviewRevisionRefV1,
) -> TestResult {
    on_host(&lab.gateway, move |host| {
        erase(host, kind, &reference).map_err(|error| error.to_string())
    })
    .await
}

#[tokio::test]
async fn an_erased_option_spec_weakens_the_claim_with_and_without_an_ensemble() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let option_spec = lab.request.option_spec.clone();
    erased(&lab, GatewayRevisionKindV1::OptionSpec, option_spec).await?;
    let alone = lab.read(&lab.alone()).await?;
    let forks = lab.read(&lab.uri()).await?;
    for answer in [&alone, &forks] {
        assert_eq!(
            answer["claims"]["replay_claim"],
            "unverifiable-artifacts-missing"
        );
    }
    assert_eq!(alone["availability"]["withheld"], deleted_reactions());
    // The Forks' own records are whole, so they are still listed.
    assert_eq!(forks["availability"]["withheld"], json!([]));
    assert_eq!(list(&forks["reactions"]).len(), 60);
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn each_grant_is_required_for_what_it_reads() -> TestResult {
    let lab = unrun(without(GatewayOperationV1::READ_PREVIEW_EVIDENCE)).await?;
    let denied = refused(StatusCode::FORBIDDEN, "unauthorized", false);
    assert_eq!(refusal_on(&lab.app, &lab.alone()).await?, denied);
    drop(lab);

    let lab = unrun(without(GatewayOperationV1::READ_ENSEMBLE)).await?;
    lab.read(&lab.alone()).await?;
    assert_eq!(refusal_on(&lab.app, &lab.uri()).await?, denied);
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
    // No Fork is read, so a read limit no Fork meets refuses nothing.
    let narrow = lab.changed(|gateway| {
        gateway.counterfactual.evidence.declared_input_limit = 1;
    });
    read_on(&narrow, &lab.uri()).await?;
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

/// Revoke the consent `consent_ref` of the lab's actor.
async fn revoke(lab: &LabV1, consent_ref: &Value) -> TestResult<StatusCode> {
    let revocation = json!({"consent_ref": consent_ref});
    let (status, _) = send(
        &lab.app,
        "POST",
        "/v1/me/consent-revocations",
        Some("revoke"),
        Some(&revocation),
    )
    .await?;
    Ok(status)
}

fn consent_refused(code: &str) -> (StatusCode, Value, Value) {
    refused(StatusCode::FORBIDDEN, code, false)
}

#[tokio::test]
async fn a_consent_the_principal_does_not_hold_is_invalid() -> TestResult {
    let lab = unrun(super::lab::OPERATIONS.to_vec()).await?;
    let request = lab.request.clone();
    let unheld = EntityId::new();
    let preview = on_host(&lab.gateway, move |host| {
        interrupted(host, &request, "unheld", unheld, None)
    })
    .await?;
    let uri = format!("/v1/decision-previews/{preview}/evidence");
    assert_eq!(
        refusal_on(&lab.app, &uri).await?,
        consent_refused("consent-invalid")
    );
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_revoked_ensemble_consent_refuses_only_the_ensemble_read() -> TestResult {
    let lab = lab(PlanV1 {
        split_consent: true,
        ..PlanV1::default()
    })
    .await?;
    let answer = lab.read(&lab.uri()).await?;
    let preview = json!(lab.consent.to_string());
    let ensemble = list(&answer["authorization"][1]["consent_refs"])
        .iter()
        .find(|consent| **consent != preview)
        .ok_or("the ensemble has a consent of its own")?;
    assert_eq!(revoke(&lab, ensemble).await?, StatusCode::CREATED);
    lab.read(&lab.alone()).await?;
    assert_eq!(
        refusal_on(&lab.app, &lab.uri()).await?,
        consent_refused("revoked")
    );
    drop(lab);
    Ok(())
}

/// Which store command of an ensemble read reads the first chunk of a Fork.
const FIRST_CHUNK: usize = 8;

/// The lab's router, whose reads wait at the gate after their store command
/// number `command`, counted from 1, and after each one that follows it.
pub(super) fn gated_after(lab: &LabV1, command: usize) -> (Arc<CommandGateV1>, Router) {
    let gate = Arc::new(CommandGateV1::default());
    gate.pass.store(command.saturating_sub(1), Ordering::SeqCst);
    let held = Arc::clone(&gate);
    let app = lab.changed(|gateway| {
        gateway.counterfactual.evidence.gate = Some(held);
        gateway.counterfactual.evidence.budget = Duration::from_mins(1);
    });
    (gate, app)
}

/// [`gated_after`] the first chunk of a Fork.
fn gated(lab: &LabV1) -> (Arc<CommandGateV1>, Router) {
    gated_after(lab, FIRST_CHUNK)
}

/// What `read` answers when `change` runs while the gate holds it.
pub(super) async fn changed_between_commands<T>(
    gate: &CommandGateV1,
    read: impl Future<Output = TestResult<T>>,
    change: impl Future<Output = TestResult>,
) -> TestResult<T> {
    tokio::pin!(read);
    let changing = async {
        gate.read.acquire().await?.forget();
        change.await?;
        gate.open.add_permits(1);
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    tokio::select! {
        changed = changing => changed?,
        _ = &mut read => return Err("the read ended before the change".into()),
    }
    read.await
}

/// The revocation commits between the chunks only because the read holds no
/// authority fence.
#[tokio::test]
async fn a_consent_revoked_between_two_chunks_refuses_the_read() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let (gate, app) = gated(&lab);
    let uri = lab.uri();
    let revocation = async {
        let consent = json!(lab.consent.to_string());
        assert_eq!(revoke(&lab, &consent).await?, StatusCode::CREATED);
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let read = changed_between_commands(&gate, refusal_on(&app, &uri), revocation).await?;
    assert_eq!(read, consent_refused("revoked"));
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn a_redaction_between_two_chunks_refuses_the_read() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let (gate, app) = gated(&lab);
    let uri = lab.uri();
    let read = changed_between_commands(&gate, refusal_on(&app, &uri), redact(&lab)).await?;
    assert_eq!(
        read,
        refused(StatusCode::CONFLICT, "append-conflict", false)
    );
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn an_erased_fork_is_gone_even_after_the_consent_is_revoked() -> TestResult {
    let lab = lab(PlanV1::default()).await?;
    let consent = json!(lab.consent.to_string());
    assert_eq!(revoke(&lab, &consent).await?, StatusCode::CREATED);
    assert_eq!(
        refusal_on(&lab.app, &lab.uri()).await?,
        consent_refused("revoked")
    );
    freeze(&lab, fork_timeline(&lab, 0)?).await?;
    assert_eq!(
        refusal_on(&lab.app, &lab.uri()).await?,
        refused(StatusCode::GONE, "deleted", false)
    );
    drop(lab);
    Ok(())
}

#[tokio::test]
async fn erased_request_content_is_gone_before_any_consent_answer() -> TestResult {
    let lab = unrun(super::lab::OPERATIONS.to_vec()).await?;
    let consent = json!(lab.consent.to_string());
    assert_eq!(revoke(&lab, &consent).await?, StatusCode::CREATED);
    let root = actor_results_root(actor()?.inner(), 1);
    freeze(&lab, root).await?;
    assert_eq!(
        refusal_on(&lab.app, &lab.uri()).await?,
        refused(StatusCode::GONE, "deleted", false)
    );
    drop(lab);
    Ok(())
}

/// Over a Memory store the read checks the consent too. Provisioning bound the
/// store's authority records to its own composition, so the Gateway cannot
/// record the denial and fails closed.
#[tokio::test]
async fn over_a_memory_store_the_read_checks_the_consent() -> TestResult {
    let lab = lab(PlanV1 {
        run: None,
        memory: true,
        ..PlanV1::default()
    })
    .await?;
    let (request, consent) = (lab.request.clone(), lab.consent);
    let (held, unheld) = on_host(&lab.gateway, move |host| {
        let held = interrupted(host, &request, "held", consent, None)?;
        let unheld = interrupted(host, &request, "unheld", EntityId::new(), None)?;
        Ok((held, unheld))
    })
    .await?;
    let of = |preview| format!("/v1/decision-previews/{preview}/evidence");
    let not_ready = refused(StatusCode::CONFLICT, "preview-not-ready", true);
    assert_eq!(refusal_on(&lab.app, &of(held)).await?, not_ready);
    let closed = refused(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily-unavailable",
        true,
    );
    assert_eq!(refusal_on(&lab.app, &of(unheld)).await?, closed);
    let unknown = of(EventId::new());
    assert_eq!(refusal_on(&lab.app, &unknown).await?, not_found());
    drop(lab);
    Ok(())
}

pub(super) async fn freeze(lab: &LabV1, timeline: TimelineId) -> TestResult {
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
