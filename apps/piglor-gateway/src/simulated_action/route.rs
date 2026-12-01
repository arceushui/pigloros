//! The served `submitSimulatedAction` route.
//!
//! `POST /v1/decision-previews/{preview_id}/actions` admits one
//! `world.action.v1` proposal against a `committed` Decision Preview of the
//! acting entity. A malformed path ID, body, `Idempotency-Key`, `event_type`
//! or `capability` is `400` before the authority decision, and so is another
//! `world.action` version (`unsupported-version`); an actor that differs from
//! the payload's, or a payload the Gateway cannot encode, is `422
//! admission-rejected` before it. The decided request is admitted by
//! [`Gateway::submit_simulated_action`] on its own task, so a cancelled
//! request never releases its permit or its in-flight slot early.
//!
//! The answer is `201` with the committed Event receipt, or `200` with the
//! same Event for an exact retry; every refusal is one problem of the
//! contract. Every response carries `Cache-Control: no-store` (see
//! `http::finish`).

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use pos_core::{EntityId, EventId, ProposedAction};
use pos_runtime::ActionRejectionOriginV1;
use serde::Deserialize;
use serde_json::{json, Value};
use ulid::Ulid;

use super::{
    SimulatedActionErrorV1, SimulatedActionOutcomeV1, SimulatedActionReceiptV1,
    SimulatedActionRequestV1, SimulatedRefusalV1,
};
use crate::{
    decision_preview::route::{preview_problem, quota_exceeded_for, COMMITTED_RECEIPT_SCHEMA_ID},
    problem::{ProblemCodeV1, ProblemV1},
    revision::canonical_ulid,
    Gateway, GatewayError, EVENT_TYPE_ACTION,
};

/// The only capability a simulated action names.
const SIMULATED_ACTION_CAPABILITY: &str = "world.action.v1.submit";
/// The largest `observed_seq` the contract's integer type holds.
const MAX_OBSERVED_SEQ: u64 = (1 << 53) - 1;
/// The detail of a body outside the `SimulatedActionRequest` schema.
const MALFORMED_BODY: &str = "the body is not a simulated action request";
/// The detail of an ID that is no canonical ULID.
const MALFORMED_ID: &str = "an ID is not a canonical ULID";

/// The body of `submitSimulatedAction`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimulatedActionBodyV1 {
    entity_id: String,
    event_type: String,
    capability: String,
    payload: Value,
    observed_seq: u64,
}

/// The `400 invalid-request` of a request outside the contract.
fn invalid_request(detail: &'static str) -> ProblemV1 {
    ProblemV1::new(
        ProblemCodeV1::InvalidRequest,
        StatusCode::BAD_REQUEST,
        detail,
    )
}

/// The `422 admission-rejected` of a payload the Gateway refuses to encode.
fn admission_rejected(detail: &'static str) -> ProblemV1 {
    ProblemV1::new(
        ProblemCodeV1::AdmissionRejected,
        StatusCode::UNPROCESSABLE_ENTITY,
        detail,
    )
}

/// The ULID of a canonical ID text.
fn parse_id(text: &str) -> Result<Ulid, ProblemV1> {
    canonical_ulid(text).ok_or_else(|| invalid_request(MALFORMED_ID))
}

/// Whether `text` is a version number: `0` or digits without a leading zero.
fn is_version_number(text: &str) -> bool {
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    digits && (text == "0" || text.starts_with(|first: char| matches!(first, '1'..='9')))
}

/// Whether `event_type` names another version of `world.action`.
fn is_other_action_version(event_type: &str) -> bool {
    event_type
        .strip_prefix("world.action.v")
        .is_some_and(is_version_number)
}

/// The refusal of an `event_type` other than `world.action.v1`.
fn event_type_problem(event_type: &str) -> ProblemV1 {
    if is_other_action_version(event_type) {
        ProblemV1::new(
            ProblemCodeV1::UnsupportedVersion,
            StatusCode::BAD_REQUEST,
            "unknown event type",
        )
    } else {
        invalid_request("event_type must be world.action.v1")
    }
}

/// The body of a request whose `event_type` and `capability` are the
/// constants the contract fixes and whose `observed_seq` is an integer of
/// the contract.
fn checked_body(body: &Value) -> Result<SimulatedActionBodyV1, ProblemV1> {
    let body = SimulatedActionBodyV1::deserialize(body)
        .ok()
        .filter(|body| body.observed_seq <= MAX_OBSERVED_SEQ && body.payload.is_object())
        .ok_or_else(|| invalid_request(MALFORMED_BODY))?;
    if body.event_type != EVENT_TYPE_ACTION {
        return Err(event_type_problem(&body.event_type));
    }
    if body.capability != SIMULATED_ACTION_CAPABILITY {
        return Err(invalid_request("only simulated actions are accepted"));
    }
    Ok(body)
}

/// The `actor_entity_id` a payload names.
fn payload_actor(payload: &Value) -> Option<&str> {
    payload.get("actor_entity_id").and_then(Value::as_str)
}

/// The proposal of `body` acting as its `entity_id`, which must be the
/// payload's actor.
fn proposal_of(body: &SimulatedActionBodyV1) -> Result<ProposedAction, ProblemV1> {
    let actor = parse_id(&body.entity_id).map(EntityId::from_ulid)?;
    if payload_actor(&body.payload) != Some(body.entity_id.as_str()) {
        return Err(admission_rejected(
            "domain validation failed: entity_id differs from payload.actor_entity_id",
        ));
    }
    crate::build_proposed_action(actor, &body.event_type, &body.payload, &body.capability)
        .map_err(|_| admission_rejected("the payload is not an admissible world.action.v1"))
}

/// The request of a `submitSimulatedAction` call, before the authority
/// decision.
///
/// # Errors
/// `400` for a malformed ID, body or fixed member, `400
/// unsupported-version` for another `world.action` version, and `422
/// admission-rejected` for an actor mismatch or a payload that cannot be
/// encoded.
fn parse_submission(
    preview_id: &str,
    idempotency_key: String,
    body: &Value,
) -> Result<SimulatedActionRequestV1, ProblemV1> {
    let preview_id = parse_id(preview_id).map(EventId::from_ulid)?;
    let body = checked_body(body)?;
    let proposal = proposal_of(&body)?;
    Ok(SimulatedActionRequestV1 {
        preview_id,
        idempotency_key,
        proposal,
        observed_seq: body.observed_seq,
    })
}

/// The `CommittedEventReceipt` of `receipt`.
pub(crate) fn committed_receipt_json(receipt: &SimulatedActionReceiptV1) -> Value {
    json!({
        "schema_id": COMMITTED_RECEIPT_SCHEMA_ID,
        "timeline_id": receipt.timeline_id.to_string(),
        "event_id": receipt.event_id.to_string(),
        "seq": receipt.seq.as_u64(),
        "event_schema_id": EVENT_TYPE_ACTION,
        "next_cursor": receipt.next_cursor,
    })
}

/// The problem of a refusal that is one fixed answer.
fn refusal_problem(refusal: SimulatedRefusalV1) -> Response {
    match refusal {
        SimulatedRefusalV1::IncompatibleProfile => ProblemV1::new(
            ProblemCodeV1::IncompatibleProfile,
            StatusCode::CONFLICT,
            "no World action catalogue is installed on this host",
        ),
        SimulatedRefusalV1::AdmissionUnready => ProblemV1::new(
            ProblemCodeV1::TemporarilyUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "action receipt maintenance is not ready",
        )
        .retryable(),
        SimulatedRefusalV1::InFlightLimit => ProblemV1::new(
            ProblemCodeV1::ResourceLimitExceeded,
            StatusCode::TOO_MANY_REQUESTS,
            "the Principal has four simulated action requests in flight",
        )
        .retryable(),
        SimulatedRefusalV1::FactualTimelineLimit => ProblemV1::new(
            ProblemCodeV1::ResourceLimitExceeded,
            StatusCode::TOO_MANY_REQUESTS,
            "the Principal holds the most factual Timelines",
        ),
    }
    .into_response()
}

/// The problem of an action rejected by `origin`: the owning `ActionApprover`
/// is `approval-rejected`, every earlier or later check `admission-rejected`.
fn rejection_problem(origin: ActionRejectionOriginV1) -> ProblemV1 {
    match origin {
        ActionRejectionOriginV1::Approver => ProblemV1::new(
            ProblemCodeV1::ApprovalRejected,
            StatusCode::UNPROCESSABLE_ENTITY,
            "the action approver rejected the action",
        ),
        ActionRejectionOriginV1::Registry | ActionRejectionOriginV1::ApprovedOutput => {
            admission_rejected("the action was not admitted")
        }
    }
}

/// The answer to a failure the served `submitAction` shares.
fn gateway_problem(error: GatewayError) -> Response {
    match error {
        GatewayError::ActionRejectedBy { origin, .. } => rejection_problem(origin).into_response(),
        other => other.into_response(),
    }
}

/// The problem of one refused simulated action.
pub(crate) fn simulated_action_problem(error: SimulatedActionErrorV1) -> Response {
    match error {
        SimulatedActionErrorV1::Gateway(error) => gateway_problem(error),
        SimulatedActionErrorV1::Preview(error) => preview_problem(error),
        SimulatedActionErrorV1::Refused(refusal) => refusal_problem(refusal),
        SimulatedActionErrorV1::QuotaExceeded { retry_after } => quota_exceeded_for(
            "the Principal used its simulated action attempts for this minute",
            retry_after,
        ),
    }
}

/// The `201` of a committed action or the `200` of its exact retry.
fn outcome_response(outcome: &SimulatedActionOutcomeV1) -> Response {
    let status = if outcome.retried {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    (status, Json(committed_receipt_json(&outcome.receipt))).into_response()
}

/// Admit `request` on its own task, which owns the permit and the in-flight
/// slot until the admission settles.
async fn admit_holding(
    gateway: Gateway,
    request: SimulatedActionRequestV1,
) -> Result<SimulatedActionOutcomeV1, SimulatedActionErrorV1> {
    tokio::spawn(async move { gateway.submit_simulated_action(request).await })
        .await
        .unwrap_or(Err(SimulatedActionErrorV1::Gateway(
            GatewayError::StoreExecutorUnhealthy,
        )))
}

/// `POST /v1/decision-previews/{preview_id}/actions`.
pub(crate) async fn submit_simulated_action_route(
    gateway: &Gateway,
    preview_id: &str,
    idempotency_key: String,
    body: &Value,
) -> Response {
    match parse_submission(preview_id, idempotency_key, body) {
        Ok(request) => admit_holding(gateway.clone(), request)
            .await
            .map_or_else(simulated_action_problem, |outcome| {
                outcome_response(&outcome)
            }),
        Err(problem) => problem.into_response(),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
