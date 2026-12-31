//! The `createReplay` and `getReplay` handlers, their body and their JSON.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{ReplayErrorV1, ReplayReceiptV1};
use crate::{
    counterfactual_routes::{route::counterfactual_problem, CounterfactualErrorV1},
    decision_preview::route::{availability_json, is_execution_profile_id},
    executor::counterfactual::{
        read_models::replay::{ReplayStateViewV1, ReplayViewV1},
        records::{replay::ReplayRequestV1, RequestedClaimV1},
    },
    operation::{CreateReplayOperation, OperationAuthority, ReadReplayOperation},
    problem::{ProblemCodeV1, ProblemV1},
    revision::canonical_ulid,
    subject_export::route::AbandonOnDropV1,
    Gateway,
};

const ADMISSION_RECEIPT_SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:admission-receipt";
const REPLAY_SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:replay";
/// The reproducibility class of every Replay served now.
const SERVED_CLASS: &str = "recorded-replay";

/// The body of `createReplay`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayBodyV1 {
    export_id: String,
    expected_manifest_digest: String,
    timeline_id: String,
    reproducibility_class: String,
    profile_id: String,
    minimum_replay_claim: String,
}

fn malformed() -> ProblemV1 {
    ProblemV1::new(
        ProblemCodeV1::InvalidRequest,
        StatusCode::BAD_REQUEST,
        "the body or the path is not a Replay request",
    )
}

/// The digest of 64 lower-case hex digits.
fn digest(text: &str) -> Option<[u8; 32]> {
    blake3::Hash::from_hex(text)
        .ok()
        .filter(|digest| digest.to_hex().as_str() == text)
        .map(Into::into)
}

/// A minimum claim the contract lets a request name.
fn minimum_claim(name: &str) -> Option<RequestedClaimV1> {
    [
        RequestedClaimV1::Exact,
        RequestedClaimV1::ExactAuthoritativeWithRedactedViews,
        RequestedClaimV1::StructuralOnly,
        RequestedClaimV1::UnverifiableArtifactsMissing,
    ]
    .into_iter()
    .find(|claim| claim.as_str() == name)
}

/// The request of a body, and whether its reproducibility class is served.
fn replay_request(body: &Value) -> Result<(ReplayRequestV1, bool), ProblemV1> {
    let body = body
        .is_object()
        .then(|| ReplayBodyV1::deserialize(body).ok())
        .flatten()
        .ok_or_else(malformed)?;
    let served = match body.reproducibility_class.as_str() {
        SERVED_CLASS => true,
        "profile-recomputation" | "cross-profile-conformance" => false,
        _ => return Err(malformed()),
    };
    let request = canonical_ulid(&body.export_id)
        .zip(digest(&body.expected_manifest_digest))
        .zip(canonical_ulid(&body.timeline_id))
        .zip(minimum_claim(&body.minimum_replay_claim))
        .filter(|_| is_execution_profile_id(&body.profile_id))
        .map(
            |(((export_id, expected_manifest_digest), timeline_id), minimum_replay_claim)| {
                ReplayRequestV1 {
                    export_id,
                    expected_manifest_digest,
                    timeline_id,
                    profile_id: body.profile_id,
                    minimum_replay_claim,
                }
            },
        )
        .ok_or_else(malformed)?;
    Ok((request, served))
}

/// `digest` in lower-case hex.
fn hex(digest: [u8; 32]) -> String {
    blake3::Hash::from_bytes(digest).to_hex().to_string()
}

fn receipt_json(receipt: &ReplayReceiptV1) -> Value {
    let id = receipt.claim_event_id.to_string();
    json!({
        "schema_id": ADMISSION_RECEIPT_SCHEMA_ID,
        "request_id": id,
        "operation_id": id,
        "state": "admitted",
        "operation_url": format!("/v1/replays/{id}"),
        "idempotency_key_digest": hex(receipt.idempotency_key_digest),
        "bound_inputs": {
            "manifest": hex(receipt.manifest_digest),
            "execution_profile": hex(receipt.profile_digest),
        },
    })
}

/// The `Replay` resource.
fn replay_json(view: &ReplayViewV1) -> Value {
    let (state, failure, verification) = match &view.state {
        ReplayStateViewV1::Admitted => ("admitted", Value::Null, None),
        ReplayStateViewV1::Failed(failure) => (
            "failed",
            json!({"code": failure.code, "retryable": failure.retryable}),
            None,
        ),
        ReplayStateViewV1::Complete(verification) => ("complete", Value::Null, Some(verification)),
    };
    let mode = &view.mode_profile;
    json!({
        "schema_id": REPLAY_SCHEMA_ID,
        "id": view.claim_event_id.to_string(),
        "generation": view.generation,
        "provenance": {
            "digest": hex(view.provenance_digest),
            "origin": "host-derived",
        },
        "mode_profile": {
            "profile_kind": "gateway-mode-v1",
            "mode_profile_id": mode.profile.as_str(),
            "mode": mode.profile.mode(),
            "mode_profile_digest": hex(mode.digest),
            "binding_epoch": mode.binding_epoch.get(),
        },
        "execution_profile": {
            "profile_kind": "epf1",
            "state": "installed",
            "profile_id": view.profile_id,
            "profile_digest": hex(view.profile_digest),
        },
        "availability": availability_json(&[]),
        "export_id": view.export_id.to_string(),
        "timeline_id": view.timeline_id.to_string(),
        "state": state,
        "manifest_digest": hex(view.manifest_digest),
        "reproducibility_class": verification
            .map_or(SERVED_CLASS, |verification| &verification.reproducibility_class),
        "verification_outcome": verification
            .map(|verification| &verification.verification_outcome),
        "replay_claim": view.replay_claim,
        "divergence_report_digest": verification
            .and_then(|verification| verification.divergence_report_digest)
            .map(hex),
        "result_digest": verification.map(|verification| hex(verification.result_digest)),
        "failure": failure,
    })
}

fn conflict(code: ProblemCodeV1, detail: &'static str) -> Response {
    ProblemV1::new(code, StatusCode::CONFLICT, detail).into_response()
}

/// The problem of one refused Replay operation.
fn replay_problem(error: ReplayErrorV1) -> Response {
    match error {
        ReplayErrorV1::Counterfactual(error) => counterfactual_problem(error),
        ReplayErrorV1::ProfileNotInstalled => conflict(
            ProblemCodeV1::IncompatibleProfile,
            "the Replay profile is not installed",
        ),
        ReplayErrorV1::BuildBusy => ProblemV1::new(
            ProblemCodeV1::ResourceLimitExceeded,
            StatusCode::TOO_MANY_REQUESTS,
            "another export build is running",
        )
        .retryable()
        .into_response(),
        ReplayErrorV1::ArtifactMissing => conflict(
            ProblemCodeV1::ArtifactMissing,
            "the export holds no Replay record for this Timeline",
        ),
        ReplayErrorV1::OtherRelease => conflict(
            ProblemCodeV1::IncompatibleProfile,
            "the export was made by another release; make a new export",
        ),
        ReplayErrorV1::ClaimInsufficient => conflict(
            ProblemCodeV1::ReplayClaimInsufficient,
            "the record's claim is weaker than the minimum",
        ),
    }
}

/// `POST /v1/replays`: admit one Replay under the permit of its
/// `replay.create` decision, on a task that owns the permit.
pub(crate) async fn create_replay_route(
    gateway: &Gateway,
    authority: OperationAuthority<CreateReplayOperation>,
    idempotency_key: String,
    body: &Value,
) -> Response {
    let (request, served) = match replay_request(body) {
        Ok(request) => request,
        Err(problem) => return problem.into_response(),
    };
    let permit = match authority.authorize(gateway, None).await {
        Ok(permit) => permit,
        Err(error) => return error.into_response(),
    };
    let gateway = gateway.clone();
    // Set when this request is dropped, which ends its build.
    let abandoned = AbandonOnDropV1::default();
    let flag = abandoned.flag();
    let settled = tokio::spawn(async move {
        gateway
            .create_replay_unless(permit, &idempotency_key, request, served, &flag)
            .await
    })
    .await;
    settled
        .unwrap_or_else(|_| Err(CounterfactualErrorV1::Internal.into()))
        .map_or_else(replay_problem, |receipt| {
            (StatusCode::ACCEPTED, Json(receipt_json(&receipt))).into_response()
        })
}

/// `GET /v1/replays/{replay_id}`: read one Replay under the permit of its
/// `replay.read` decision.
pub(crate) async fn read_replay_route(
    gateway: &Gateway,
    authority: OperationAuthority<ReadReplayOperation>,
    replay_id: &str,
) -> Response {
    let Some(claim_event_id) = canonical_ulid(replay_id) else {
        return malformed().into_response();
    };
    let permit = match authority.authorize(gateway, None).await {
        Ok(permit) => permit,
        Err(error) => return error.into_response(),
    };
    gateway
        .read_own_replay(permit, claim_event_id)
        .await
        .map_or_else(replay_problem, |view| {
            Json(replay_json(&view)).into_response()
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_of_the_record_is_a_conflict() {
        for error in [
            ReplayErrorV1::OtherRelease,
            ReplayErrorV1::ClaimInsufficient,
        ] {
            assert_eq!(replay_problem(error).status(), StatusCode::CONFLICT);
        }
    }
}
