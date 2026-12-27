//! `GET /v1/decision-previews/{preview_id}/evidence` (`getPreviewEvidence`,
//! grant `preview-evidence.read`, with `ensemble_id` also `ensemble.read`).
//!
//! `400` for a malformed ID, query or cursor; `404` for a preview or ensemble
//! that is not the acting entity's; `403` for a refused grant or consent;
//! `409` for a preview without a result, an ensemble without a readable Fork,
//! a Fork over the read limit and a stale cursor; `410` for an erased
//! ensemble; `504` for a read over its time budget.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use pos_core::EventId;
use ulid::Ulid;

use super::{
    cursor::{knowledge_cursor, reaction_cursor, BoundV1},
    read::EvidenceRequestV1,
    EvidenceErrorV1,
};
use crate::{
    counterfactual_routes::route::counterfactual_problem,
    operation::{OperationAuthority, ReadPreviewEvidenceOperation},
    problem::{ProblemCodeV1, ProblemV1},
    revision::canonical_ulid,
    Gateway, GatewayError,
};

/// The problem of a malformed path, query or cursor.
fn invalid_request() -> ProblemV1 {
    ProblemV1::new(
        ProblemCodeV1::InvalidRequest,
        StatusCode::BAD_REQUEST,
        "the path, query or cursor does not name this evidence",
    )
}

/// The members of the query, as they were written.
#[derive(Default)]
struct QueryV1<'a> {
    ensemble_id: Option<&'a str>,
    cursor: Option<&'a str>,
    knowledge_cursor: Option<&'a str>,
}

/// The query with the member `field` (`name=value`), which is given once.
fn apply_field<'a>(mut query: QueryV1<'a>, field: &'a str) -> Option<QueryV1<'a>> {
    let (name, value) = field.split_once('=')?;
    let slot = match name {
        "ensemble_id" => &mut query.ensemble_id,
        "cursor" => &mut query.cursor,
        "knowledge_cursor" => &mut query.knowledge_cursor,
        _ => return None,
    };
    slot.replace(value).is_none().then_some(query)
}

/// The request of `preview_id` and the raw query string; a cursor belongs to
/// the preview and ensemble the request names.
fn evidence_request(preview_id: &str, raw: Option<&str>) -> Option<EvidenceRequestV1> {
    let preview_id = EventId::from_ulid(canonical_ulid(preview_id)?);
    let query = raw
        .into_iter()
        .flat_map(|raw| raw.split('&'))
        .filter(|field| !field.is_empty())
        .try_fold(QueryV1::default(), apply_field)?;
    let ensemble_id: Option<Ulid> = match query.ensemble_id {
        Some(text) => Some(canonical_ulid(text)?),
        None => None,
    };
    let bound = ensemble_id.map(|ensemble_id| BoundV1 {
        preview_id,
        ensemble_id,
    });
    let after = match query.cursor {
        Some(text) => Some(reaction_cursor(text, bound?)?),
        None => None,
    };
    let from = match query.knowledge_cursor {
        Some(text) => Some(knowledge_cursor(text, bound?)?),
        None => None,
    };
    Some(EvidenceRequestV1 {
        preview_id,
        ensemble_id,
        after,
        from,
    })
}

/// A `409` that a retry may or may not clear.
fn conflict(code: ProblemCodeV1, detail: &'static str, retryable: bool) -> Response {
    let problem = ProblemV1::new(code, StatusCode::CONFLICT, detail);
    if retryable {
        problem.retryable().into_response()
    } else {
        problem.into_response()
    }
}

/// The problem of one refused evidence read.
fn evidence_problem(error: EvidenceErrorV1) -> Response {
    use ProblemCodeV1 as Code;
    match error {
        EvidenceErrorV1::Refused(error) => counterfactual_problem(error),
        EvidenceErrorV1::PreviewNotReady { retryable } => conflict(
            Code::PreviewNotReady,
            "the preview has no committed result",
            retryable,
        ),
        EvidenceErrorV1::Incomplete { retryable } => conflict(
            Code::CounterfactualIncomplete,
            "the ensemble has no evidence to read",
            retryable,
        ),
        EvidenceErrorV1::ReadLimit => conflict(
            Code::ResourceLimitExceeded,
            "a Fork declares more inputs than one read may take",
            false,
        ),
        EvidenceErrorV1::ForkChanged => conflict(
            Code::MixedForkGeneration,
            "a Fork generation changed",
            false,
        ),
        EvidenceErrorV1::Redacted => conflict(
            Code::AppendConflict,
            "the store was redacted since this read began",
            false,
        ),
        EvidenceErrorV1::Budget(budget) => GatewayError::EventReadTimeExceeded {
            maximum_micros: u64::try_from(budget.as_micros()).unwrap_or(u64::MAX),
        }
        .into_response(),
    }
}

/// `GET /v1/decision-previews/{preview_id}/evidence`: one page of the evidence
/// of a preview of the acting entity, under the permit of its
/// `preview-evidence.read` decision.
pub(crate) async fn read_evidence_route(
    gateway: &Gateway,
    authority: OperationAuthority<ReadPreviewEvidenceOperation>,
    preview_id: &str,
    query: Option<&str>,
) -> Response {
    let Some(request) = evidence_request(preview_id, query) else {
        return invalid_request().into_response();
    };
    match authority.authorize(gateway, None).await {
        Ok(permit) => gateway
            .preview_evidence(permit, request)
            .await
            .map_or_else(evidence_problem, |body| {
                (StatusCode::OK, Json(body)).into_response()
            }),
        Err(error) => error.into_response(),
    }
}
