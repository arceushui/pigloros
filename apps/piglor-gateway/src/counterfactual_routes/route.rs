//! The Fork and Ensemble route handlers.
//!
//! A malformed ID or body is refused before the authority decision, and so are
//! an oversized request and one this Gateway does not run yet. A decided
//! create request is admitted on its own task, which owns the permit until the
//! admission settles, so a cancelled request never releases the authority fence
//! early. Every refusal is one problem of the contract.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::Value;
use ulid::Ulid;

use super::{
    body::{ensemble_request, fork_request},
    render::{ensemble_json, fork_json, receipt_json},
    result_render::ensemble_result_json,
    CounterfactualErrorV1, CounterfactualReceiptV1,
};
use crate::{
    decision_preview::route::{preview_internal_failure, preview_problem, quota_exceeded_for},
    executor::counterfactual::{commit::CommitRequestV1, quota::QuotaRefusalV1},
    operation::{
        CreateEnsembleOperation, CreateForkOperation, OperationAuthority, OperationSpecV1,
        ReadEnsembleOperation, ReadEnsembleResultOperation, ReadForkOperation,
    },
    problem::{ProblemCodeV1, ProblemV1},
    revision::canonical_ulid,
    Gateway, GatewayError, GatewayOperationPermitV1,
};

fn problem(code: ProblemCodeV1, status: StatusCode, detail: impl Into<String>) -> Response {
    ProblemV1::new(code, status, detail).into_response()
}

/// The retryable `429` of a bound that frees itself.
fn retry_later(detail: &'static str) -> Response {
    ProblemV1::new(
        ProblemCodeV1::ResourceLimitExceeded,
        StatusCode::TOO_MANY_REQUESTS,
        detail,
    )
    .retryable()
    .into_response()
}

/// The `429` of a ceiling that no retry lifts.
fn ceiling(detail: &'static str) -> Response {
    problem(
        ProblemCodeV1::ResourceLimitExceeded,
        StatusCode::TOO_MANY_REQUESTS,
        detail,
    )
}

fn quota_problem(refusal: QuotaRefusalV1) -> Response {
    match refusal {
        QuotaRefusalV1::InFlight => {
            retry_later("too many counterfactual requests of the Principal are in flight")
        }
        QuotaRefusalV1::PerMinute { retry_after } => quota_exceeded_for(
            "the Principal used its counterfactual admissions for this minute",
            retry_after,
        ),
        QuotaRefusalV1::Running => {
            retry_later("too many counterfactual Forks of the Principal are running")
        }
        QuotaRefusalV1::HostCeiling => {
            ceiling("the store holds as many counterfactual requests as it may")
        }
        QuotaRefusalV1::RootTimelines => {
            ceiling("the store has no room for a counterfactual-results root Timeline")
        }
        QuotaRefusalV1::ActorRoot => ceiling("the counterfactual-results Timeline is full"),
    }
}

/// The problem of one refused counterfactual operation.
pub(crate) fn counterfactual_problem(error: CounterfactualErrorV1) -> Response {
    match error {
        CounterfactualErrorV1::Gateway(error) => error.into_response(),
        CounterfactualErrorV1::Preview(error) => preview_problem(error),
        CounterfactualErrorV1::Quota(refusal) => quota_problem(refusal),
        CounterfactualErrorV1::Rejected(detail) => problem(
            ProblemCodeV1::AdmissionRejected,
            StatusCode::UNPROCESSABLE_ENTITY,
            detail,
        ),
        CounterfactualErrorV1::NotFound => GatewayError::ResourceUnavailable.into_response(),
        CounterfactualErrorV1::Unavailable => unavailable(),
        other => fixed_problem(&other),
    }
}

/// The retryable `503` of a store that cannot answer now.
fn unavailable() -> Response {
    ProblemV1::new(
        ProblemCodeV1::TemporarilyUnavailable,
        StatusCode::SERVICE_UNAVAILABLE,
        "the counterfactual store cannot answer now",
    )
    .retryable()
    .into_response()
}

/// The problem of a refusal with a fixed text; any other failure is internal.
fn fixed_problem(error: &CounterfactualErrorV1) -> Response {
    use ProblemCodeV1 as Code;
    let (code, status, detail) = match error {
        CounterfactualErrorV1::NotComposed => (
            Code::TemporarilyUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "the Gateway runs no counterfactual composition",
        ),
        CounterfactualErrorV1::Deleted => (
            Code::Deleted,
            StatusCode::GONE,
            "an input of the resource was erased",
        ),
        CounterfactualErrorV1::Revoked => (
            Code::Revoked,
            StatusCode::FORBIDDEN,
            "a consent of the resource was revoked",
        ),
        CounterfactualErrorV1::IdempotencyConflict => (
            Code::IdempotencyConflict,
            StatusCode::CONFLICT,
            "the Idempotency-Key was used for a different request",
        ),
        CounterfactualErrorV1::IncompatibleProfile => (
            Code::IncompatibleProfile,
            StatusCode::CONFLICT,
            "the profile is not installed for this room",
        ),
        _ => return preview_internal_failure(),
    };
    problem(code, status, detail)
}

/// Admit on a task that owns the permit, so a dropped request never releases
/// the fence under the store command it started.
async fn admit_holding(
    gateway: Gateway,
    permit: GatewayOperationPermitV1,
    idempotency_key: String,
    request: CommitRequestV1,
) -> Result<CounterfactualReceiptV1, CounterfactualErrorV1> {
    tokio::spawn(async move {
        Box::pin(gateway
            .create_counterfactual(permit, &idempotency_key, request))
            .await
    })
    .await
    .unwrap_or(Err(CounterfactualErrorV1::Internal))
}

async fn admit<O: OperationSpecV1>(
    gateway: &Gateway,
    authority: OperationAuthority<O>,
    idempotency_key: String,
    request: Result<CommitRequestV1, ProblemV1>,
) -> Response {
    let request = match request {
        Ok(request) => request,
        Err(problem) => return problem.into_response(),
    };
    match authority.authorize(gateway, None).await {
        Ok(permit) => admit_holding(gateway.clone(), permit, idempotency_key, request)
            .await
            .map_or_else(counterfactual_problem, |receipt| {
                (StatusCode::ACCEPTED, Json(receipt_json(&receipt))).into_response()
            }),
        Err(error) => error.into_response(),
    }
}

/// `POST /v1/decision-previews/{preview_id}/forks`: admit one Fork under the
/// permit of its `fork.create` decision.
pub async fn create_fork_route(
    gateway: &Gateway,
    authority: OperationAuthority<CreateForkOperation>,
    preview_id: &str,
    idempotency_key: String,
    body: &Value,
) -> Response {
    let request = fork_request(preview_id, body);
    admit(gateway, authority, idempotency_key, request).await
}

/// `POST /v1/decision-previews/{preview_id}/ensembles`: admit one Ensemble
/// under the permit of its `ensemble.create` decision.
pub async fn create_ensemble_route(
    gateway: &Gateway,
    authority: OperationAuthority<CreateEnsembleOperation>,
    preview_id: &str,
    idempotency_key: String,
    body: &Value,
) -> Response {
    let request = ensemble_request(preview_id, body);
    admit(gateway, authority, idempotency_key, request).await
}

/// The claim ID of the path and the permit of the read decision.
async fn read_permit<O: OperationSpecV1>(
    gateway: &Gateway,
    authority: OperationAuthority<O>,
    path_id: &str,
) -> Result<(GatewayOperationPermitV1, Ulid), Box<Response>> {
    let Some(id) = canonical_ulid(path_id) else {
        return Err(Box::new(problem(
            ProblemCodeV1::InvalidRequest,
            StatusCode::BAD_REQUEST,
            "the path names no canonical resource ID",
        )));
    };
    authority
        .authorize(gateway, None)
        .await
        .map(|permit| (permit, id))
        .map_err(|error| Box::new(error.into_response()))
}

/// `GET /v1/forks/{fork_id}`: one Fork of the acting entity under the permit of
/// its `fork.read` decision.
pub async fn read_fork_route(
    gateway: &Gateway,
    authority: OperationAuthority<ReadForkOperation>,
    fork_id: &str,
) -> Response {
    match read_permit(gateway, authority, fork_id).await {
        Ok((permit, id)) => gateway
            .read_counterfactual_fork(permit, id)
            .await
            .map_or_else(counterfactual_problem, |fork| {
                (StatusCode::OK, Json(fork_json(&fork))).into_response()
            }),
        Err(refused) => *refused,
    }
}

/// `GET /v1/ensembles/{ensemble_id}`: one Ensemble of the acting entity under
/// the permit of its `ensemble.read` decision.
pub async fn read_ensemble_route(
    gateway: &Gateway,
    authority: OperationAuthority<ReadEnsembleOperation>,
    ensemble_id: &str,
) -> Response {
    match read_permit(gateway, authority, ensemble_id).await {
        Ok((permit, id)) => gateway
            .read_counterfactual_ensemble(permit, id)
            .await
            .map_or_else(counterfactual_problem, |ensemble| {
                (StatusCode::OK, Json(ensemble_json(&ensemble))).into_response()
            }),
        Err(refused) => *refused,
    }
}

/// `GET /v1/ensembles/{ensemble_id}/result`: the result of one Ensemble under
/// the permit of its `ensemble.result.read` decision.
pub async fn read_ensemble_result_route(
    gateway: &Gateway,
    authority: OperationAuthority<ReadEnsembleResultOperation>,
    ensemble_id: &str,
) -> Response {
    match read_permit(gateway, authority, ensemble_id).await {
        Ok((permit, id)) => gateway
            .read_counterfactual_ensemble_result(permit, id)
            .await
            .map_or_else(counterfactual_problem, |result| {
                (StatusCode::OK, Json(ensemble_result_json(&result))).into_response()
            }),
        Err(refused) => *refused,
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
