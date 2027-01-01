//! The served Subject Export routes.
//!
//! - `POST /v1/me/exports` (`createExport`, grant `export.create`): the
//!   acting subject admits an export of its own data. A malformed body, an
//!   unacknowledged disclosure, an `include` outside the served classes, a
//!   `continue_from` that is no ULID and a `schema_version` other than 1 are
//!   `400` before the authority decision,
//!   like the missing or malformed `Idempotency-Key`. The admission runs on
//!   its own task, which owns the permit and the build slot until it
//!   settles; a dropped request ends its build before the next step. The
//!   `202` receipt is a function of the stored claim and the presented key
//!   alone, so an exact retry answers the same bytes.
//! - `GET /v1/me/exports/{export_id}` (`getExport`, grant `export.read`): one
//!   page of the subject's own export, resumable through `cursor`, with
//!   `manifest_signature` when the serve holds the export key. The operation
//!   is consent-exempt.
//! - `GET /v1/me/exports/{export_id}/members/{member_index}`
//!   (`getExportMember`, grant `export.member.read`): the canonical CBOR bytes
//!   of one member, as `application/cbor`.
//!
//! Every refusal is one problem of the contract. Every response carries
//! `Cache-Control: no-store` (see `http::finish`).

use std::{
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use axum::{
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use pos_core::{ArtifactRedactionStateV1, EventId, GatewayModeBindingRecordV1};
use pos_runtime::{
    export_class_name_v1, ExportIncludeV1, SubjectExportClassV1, SubjectExportLifecycleV1,
};
use serde::Deserialize;
use serde_json::{json, Value};

use super::{
    SubjectExportCursorV1, SubjectExportFailureV1, SubjectExportMemberItemV1, SubjectExportPageV1,
    SubjectExportReceiptV1, SubjectExportSeriesV1, SubjectExportSignatureV1,
};
use crate::{
    decision_preview::route::{
        availability_json, preview_internal_failure, preview_store_failure, quota_exceeded_for,
    },
    mode_profile::{produced_under_digest_v1, GatewayProducedUnderV1},
    operation::{
        CreateExportOperation, OperationAuthority, ReadExportMemberOperation, ReadExportOperation,
    },
    problem::{ProblemCodeV1, ProblemV1},
    revision::canonical_ulid,
    Gateway, GatewayError,
};

/// The `$id` of the 202 admission receipt.
const ADMISSION_RECEIPT_SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:admission-receipt";
/// The `$id` of the `Export` resource.
const EXPORT_SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:export";
/// The route of one export, followed by its `export_id`.
const EXPORT_ROUTE_PREFIX: &str = "/v1/me/exports/";
/// The only `schema_version` of a create request.
const EXPORT_REQUEST_SCHEMA_VERSION: u64 = 1;
/// The media type of every member and of the member route's body.
const MEMBER_MEDIA_TYPE: &str = "application/cbor";
/// The largest member index a path or cursor may name.
const MAX_MEMBER_INDEX: u64 = 1023;
/// The largest redaction generation a cursor may name.
const MAX_CURSOR_GENERATION: u64 = (1 << 53) - 1;
/// The prefix of an export page cursor.
const CURSOR_PREFIX: &str = "e1";
/// The detail of a body outside the `CreateExportRequest` schema.
const MALFORMED_BODY: &str = "the body is not a subject export request";

/// One data class a request may include.
#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
enum WireClassV1 {
    Events,
    Revisions,
    Ensemble,
}

/// The body of `createExport`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateExportBodyV1 {
    /// Present and an unsigned integer; [`parse_export_request`] refused
    /// every other number before, so it is 1.
    #[serde(rename = "schema_version")]
    _schema_version: u64,
    include: Vec<WireClassV1>,
    external_copy_acknowledged: bool,
    /// The export ID of the volume to continue.
    continue_from: Option<String>,
}

/// What a `createExport` body asks for: the included classes and the volume
/// it continues.
type ExportRequestV1 = (ExportIncludeV1, Option<EventId>);

/// The request of a body of this schema; `continue_from`, when present, is a
/// canonical ULID.
fn export_request(body: &Value) -> Option<ExportRequestV1> {
    let request = CreateExportBodyV1::deserialize(body)
        .ok()
        .filter(|request| request.external_copy_acknowledged)?;
    let include = export_include(&request.include)?;
    if body.get("continue_from").is_some_and(Value::is_null) {
        return None;
    }
    request.continue_from.map_or(Some((include, None)), |text| {
        canonical_ulid(&text).map(|id| (include, Some(EventId::from_ulid(id))))
    })
}

/// The included classes of `classes`: at least one, each once.
fn export_include(classes: &[WireClassV1]) -> Option<ExportIncludeV1> {
    let events = classes.contains(&WireClassV1::Events);
    let revisions = classes.contains(&WireClassV1::Revisions);
    let ensemble = classes.contains(&WireClassV1::Ensemble);
    let named = usize::from(events) + usize::from(revisions) + usize::from(ensemble);
    (named == classes.len() && !classes.is_empty()).then_some(ExportIncludeV1 {
        events,
        revisions,
        ensemble,
    })
}

/// Whether `version` names a `schema_version` other than 1: any JSON number
/// but the integer 1. A value that is no number is a malformed body instead.
fn is_unsupported_export_version(version: &Value) -> bool {
    version.is_number() && version.as_u64() != Some(EXPORT_REQUEST_SCHEMA_VERSION)
}

/// The `400 invalid-request` of a request outside the contract.
fn invalid_export_request(detail: &'static str) -> ProblemV1 {
    ProblemV1::new(
        ProblemCodeV1::InvalidRequest,
        StatusCode::BAD_REQUEST,
        detail,
    )
}

/// The request of a `createExport` body.
///
/// # Errors
/// `400 unsupported-version` for a `schema_version` that is any number other
/// than the integer 1, and `400 invalid-request` for any other body outside
/// the `CreateExportRequest` schema.
fn parse_export_request(body: &Value) -> Result<ExportRequestV1, ProblemV1> {
    if body
        .get("schema_version")
        .is_some_and(is_unsupported_export_version)
    {
        return Err(ProblemV1::new(
            ProblemCodeV1::UnsupportedVersion,
            StatusCode::BAD_REQUEST,
            "unsupported schema_version",
        ));
    }
    export_request(body).ok_or_else(|| invalid_export_request(MALFORMED_BODY))
}

/// `digest` in lower-case hex.
fn export_digest_hex(digest: [u8; 32]) -> String {
    blake3::Hash::from_bytes(digest).to_hex().to_string()
}

/// The `202` admission receipt of `receipt`: its request and operation are
/// the export ID, and it binds the pinned cut, the consent and the GMP1
/// digest the claim committed under.
fn export_receipt_json(receipt: &SubjectExportReceiptV1) -> Value {
    let id = receipt.export_id.to_string();
    json!({
        "schema_id": ADMISSION_RECEIPT_SCHEMA_ID,
        "request_id": id,
        "operation_id": id,
        "state": "admitted",
        "operation_url": format!("{EXPORT_ROUTE_PREFIX}{id}"),
        "idempotency_key_digest": export_digest_hex(receipt.idempotency_key_digest),
        "bound_inputs": {
            "cut": export_digest_hex(receipt.cut),
            "consent": export_digest_hex(receipt.consent),
            "mode_profile": export_digest_hex(receipt.mode_profile),
        },
    })
}

/// The wire name of a member redaction state.
const fn export_state_name(state: ArtifactRedactionStateV1) -> &'static str {
    match state {
        ArtifactRedactionStateV1::None => "none",
        ArtifactRedactionStateV1::RedactedViews => "redacted-views",
        ArtifactRedactionStateV1::StructuralOnly => "structural-only",
        ArtifactRedactionStateV1::EvidenceMissing => "evidence-missing",
    }
}

/// The wire name of an export lifecycle.
const fn export_lifecycle_name(lifecycle: SubjectExportLifecycleV1) -> &'static str {
    match lifecycle {
        SubjectExportLifecycleV1::Exported => "exported",
        SubjectExportLifecycleV1::Degraded => "degraded",
    }
}

/// The compiled binding `record` names; `None` for a digest of no compiled
/// profile.
fn export_binding(record: &GatewayModeBindingRecordV1) -> Option<GatewayProducedUnderV1> {
    produced_under_digest_v1(
        record.profile().profile_digest(),
        record.binding_epoch().get(),
    )
}

/// The `ProducedUnderModeProfile` entry of `record`.
fn export_produced_entry(record: &GatewayModeBindingRecordV1) -> Option<Value> {
    let binding = export_binding(record)?;
    Some(binding.produced_under_entry())
}

/// One member item of a page.
fn export_member_json(member: &SubjectExportMemberItemV1) -> Value {
    json!({
        "index": member.index,
        "class": export_class_name_v1(member.class),
        "ref": export_digest_hex(member.member_ref),
        "media_type": MEMBER_MEDIA_TYPE,
        "digest": member.content.map(|content| export_digest_hex(content.digest)),
        "byte_size": member.content.map(|content| content.byte_size),
        "state": export_state_name(member.state),
        "replay_claim": crate::erasure::replay_claim_name(member.replay_claim),
        "optionality": "required",
    })
}

/// The withheld `/members/<i>/digest` entries of `members`: one for each
/// member without evidence, by its position in the page, `unavailable` for a
/// hidden Timeline and `deleted` otherwise.
fn export_withheld(members: &[SubjectExportMemberItemV1]) -> Vec<Value> {
    members
        .iter()
        .enumerate()
        .filter(|(_, member)| member.content.is_none())
        .map(|(position, member)| {
            let reason = export_withheld_reason(member.hidden);
            json!({"member": format!("/members/{position}/digest"), "reason": reason})
        })
        .collect()
}

/// The availability reason of a member without evidence.
const fn export_withheld_reason(hidden: bool) -> &'static str {
    if hidden {
        "unavailable"
    } else {
        "deleted"
    }
}

/// The classes the claim includes, by name.
fn export_include_names(include: ExportIncludeV1) -> Vec<&'static str> {
    [
        (include.events, SubjectExportClassV1::Events),
        (include.revisions, SubjectExportClassV1::Revisions),
        (include.ensemble, SubjectExportClassV1::Ensemble),
    ]
    .into_iter()
    .filter(|(included, _)| *included)
    .map(|(_, class)| export_class_name_v1(class))
    .collect()
}

/// The `e1.` continuation of `cursor` within the export `export_id`.
fn export_cursor_text(export_id: EventId, cursor: SubjectExportCursorV1) -> String {
    format!(
        "{CURSOR_PREFIX}.{export_id}.{}.{}",
        cursor.generation, cursor.next_index
    )
}

/// The `Export` resource of `page`, or `None` when a binding it names is no
/// compiled profile.
fn export_resource(page: &SubjectExportPageV1) -> Option<Value> {
    let mode = export_binding(&page.mode_profile)?;
    let produced = page
        .produced_under
        .iter()
        .map(export_produced_entry)
        .collect::<Option<Vec<_>>>()?;
    Some(with_manifest_signature(
        export_body(page, &mode, &produced),
        page.signature.as_ref(),
    ))
}

/// The `repro_manifest.signature` value of a page.
const fn export_signature_state(signed: bool) -> &'static str {
    if signed {
        "signed"
    } else {
        "unsigned"
    }
}

/// `body` with its `manifest_signature` member when the page is signed.
fn with_manifest_signature(mut body: Value, signature: Option<&SubjectExportSignatureV1>) -> Value {
    if let Some(signature) = signature {
        body["manifest_signature"] = export_signature_json(signature);
    }
    body
}

/// `bytes` in lower-case hex.
fn export_bytes_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .filter_map(|nibble| char::from_digit(u32::from(nibble), 16))
        .collect()
}

/// The `manifest_signature` object.
fn export_signature_json(signature: &SubjectExportSignatureV1) -> Value {
    json!({
        "algorithm": "ed25519",
        "owner": signature.identity.owner_id.as_str(),
        "role": signature.identity.role.code(),
        "epoch": signature.identity.epoch,
        "public_key": export_bytes_hex(&signature.public_key),
        "signature": export_bytes_hex(&signature.signature),
    })
}

/// The `Export` body of `page` under its resolved bindings.
fn export_body(
    page: &SubjectExportPageV1,
    mode: &GatewayProducedUnderV1,
    produced: &[Value],
) -> Value {
    let withheld = export_withheld(&page.members);
    let members = page
        .members
        .iter()
        .map(export_member_json)
        .collect::<Vec<_>>();
    let next_cursor = page
        .next
        .map(|cursor| export_cursor_text(page.export_id, cursor));
    json!({
        "schema_id": EXPORT_SCHEMA_ID,
        "id": page.export_id.to_string(),
        "generation": page.generation,
        "provenance": {
            "digest": export_digest_hex(page.provenance_digest),
            "origin": "host-derived",
        },
        "mode_profile": mode.disclosure(),
        "execution_profile": {
            "profile_kind": "epf1",
            "state": "unavailable",
            "reason": "not-installed",
        },
        "availability": availability_json(&withheld),
        "include": export_include_names(page.claim.include),
        "state": export_lifecycle_name(page.lifecycle),
        "repro_manifest": {
            "digest": export_digest_hex(page.manifest.digest),
            "byte_size": page.manifest.byte_size,
            "signature": export_signature_state(page.signature.is_some()),
            "replay_claim": crate::erasure::replay_claim_name(page.replay_claim),
        },
        "series": series_json(page.series),
        "member_count": page.member_count,
        "members": members,
        "next_cursor": next_cursor,
        "replay_claim": crate::erasure::replay_claim_name(page.replay_claim),
        "external_copy_disclosure": "copies-outside-pigloros-cannot-be-recalled",
        "produced_under_mode_profiles": produced,
    })
}

fn series_json(series: SubjectExportSeriesV1) -> Value {
    json!({
        "series_id": series.series_id.to_string(),
        "volume": series.volume,
        "next_export_id": series.next_export_id.map(|id| id.to_string()),
        "more": series.more,
    })
}

/// Whether `text` is `0` or digits without a leading zero.
fn is_canonical_decimal(text: &str) -> bool {
    text == "0"
        || (text.starts_with(|first: char| matches!(first, '1'..='9'))
            && text.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The canonical decimal `text`, no larger than `maximum`.
fn canonical_decimal(text: &str, maximum: u64) -> Option<u64> {
    let value = text.parse::<u64>().ok()?;
    (is_canonical_decimal(text) && value <= maximum).then_some(value)
}

/// The export and position of a cursor `text`.
fn parse_cursor_text(text: &str) -> Option<(EventId, SubjectExportCursorV1)> {
    let mut parts = text.split('.');
    let (Some(CURSOR_PREFIX), Some(export), Some(generation), Some(index), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    Some((
        canonical_ulid(export).map(EventId::from_ulid)?,
        SubjectExportCursorV1 {
            generation: canonical_decimal(generation, MAX_CURSOR_GENERATION)?,
            next_index: canonical_decimal(index, MAX_MEMBER_INDEX)?,
        },
    ))
}

/// The cursor of a raw query: none for no query, else exactly one `cursor`
/// field that parses.
fn parse_page_cursor(
    raw_query: Option<&str>,
) -> Result<Option<(EventId, SubjectExportCursorV1)>, ProblemV1> {
    let Some(raw_query) = raw_query.filter(|query| !query.is_empty()) else {
        return Ok(None);
    };
    raw_query
        .strip_prefix("cursor=")
        .and_then(parse_cursor_text)
        .map(Some)
        .ok_or_else(|| invalid_export_request("the cursor is not a cursor of this export"))
}

/// The problem of a refusal that is not a Gateway or store failure.
fn export_refusal(error: &SubjectExportFailureV1) -> ProblemV1 {
    match error {
        SubjectExportFailureV1::NotFound => ProblemV1::from(GatewayError::ResourceUnavailable),
        SubjectExportFailureV1::BuildBusy | SubjectExportFailureV1::StoreFull => {
            limit_refusal(error)
        }
        SubjectExportFailureV1::IdempotencyConflict
        | SubjectExportFailureV1::StaleCursor
        | SubjectExportFailureV1::CursorOutOfRange
        | SubjectExportFailureV1::InvalidContinuation
        | SubjectExportFailureV1::MemberDeleted => request_refusal(error),
        _ => ProblemV1::internal(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// The `429` of a busy build slot (retryable) or a full store (not).
fn limit_refusal(error: &SubjectExportFailureV1) -> ProblemV1 {
    match error {
        SubjectExportFailureV1::BuildBusy => ProblemV1::new(
            ProblemCodeV1::ResourceLimitExceeded,
            StatusCode::TOO_MANY_REQUESTS,
            "another export build is running",
        )
        .retryable(),
        _ => ProblemV1::new(
            ProblemCodeV1::ResourceLimitExceeded,
            StatusCode::TOO_MANY_REQUESTS,
            "the store holds its maximum number of exports; a retry cannot succeed",
        ),
    }
}

/// What the `400` of a continuation or of a cursor refuses.
const fn invalid_request_detail(error: &SubjectExportFailureV1) -> &'static str {
    match error {
        SubjectExportFailureV1::InvalidContinuation => {
            "the export cannot be continued with this request"
        }
        _ => "the cursor names a member past the export",
    }
}

/// The non-retryable problem of a request or a cursor the export refuses.
fn request_refusal(error: &SubjectExportFailureV1) -> ProblemV1 {
    use ProblemCodeV1 as Code;
    let (code, status, detail) = match error {
        SubjectExportFailureV1::IdempotencyConflict => (
            Code::IdempotencyConflict,
            StatusCode::CONFLICT,
            "the Idempotency-Key was used for a different request",
        ),
        SubjectExportFailureV1::StaleCursor => (
            Code::AppendConflict,
            StatusCode::CONFLICT,
            "the cursor names an older redaction generation",
        ),
        SubjectExportFailureV1::InvalidContinuation | SubjectExportFailureV1::CursorOutOfRange => (
            Code::InvalidRequest,
            StatusCode::BAD_REQUEST,
            invalid_request_detail(error),
        ),
        _ => (
            Code::Deleted,
            StatusCode::FORBIDDEN,
            "the member's evidence is erased or frozen",
        ),
    };
    ProblemV1::new(code, status, detail)
}

/// The problem of one refused Subject Export operation.
pub(crate) fn export_problem(error: SubjectExportFailureV1) -> Response {
    match error {
        SubjectExportFailureV1::Gateway(error) => error.into_response(),
        SubjectExportFailureV1::Store(error) => preview_store_failure(error),
        SubjectExportFailureV1::QuotaExceeded { retry_after } => quota_exceeded_for(
            "the Principal used its export admissions for this minute",
            retry_after,
        ),
        other => export_refusal(&other).into_response(),
    }
}

/// The flag of one request's build, set when its route future is dropped.
#[derive(Default)]
pub(crate) struct AbandonOnDropV1(Arc<AtomicBool>);

impl AbandonOnDropV1 {
    /// The flag a detached build reads.
    pub(crate) fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0)
    }
}

impl Drop for AbandonOnDropV1 {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Run `work` on its own task, which owns the permit and the build slot it
/// captured until it settles, so a cancelled request never releases either
/// early. A cancelled request sets the flag `work` is given, which ends a
/// build before its next step.
async fn run_detached<T: Send + 'static, F>(
    work: impl FnOnce(Arc<AtomicBool>) -> F,
) -> Result<T, SubjectExportFailureV1>
where
    F: Future<Output = Result<T, SubjectExportFailureV1>> + Send + 'static,
{
    let abandoned = AbandonOnDropV1::default();
    let settled = tokio::spawn(work(abandoned.flag())).await;
    settled.unwrap_or(Err(SubjectExportFailureV1::Gateway(
        GatewayError::StoreExecutorUnhealthy,
    )))
}

/// `POST /v1/me/exports`: admit one export of the acting subject under the
/// permit of its `export.create` decision.
pub(crate) async fn create_export_route(
    gateway: &Gateway,
    authority: OperationAuthority<CreateExportOperation>,
    idempotency_key: String,
    body: &Value,
) -> Response {
    let request = match parse_export_request(body) {
        Ok(request) => request,
        Err(problem) => return problem.into_response(),
    };
    match authority.authorize(gateway, None).await {
        Ok(permit) => {
            let gateway = gateway.clone();
            run_detached(|abandoned| async move {
                gateway
                    .admit_subject_export_unless(permit, &idempotency_key, request, &abandoned)
                    .await
            })
            .await
            .map_or_else(export_problem, |receipt| {
                (StatusCode::ACCEPTED, Json(export_receipt_json(&receipt))).into_response()
            })
        }
        Err(error) => error.into_response(),
    }
}

/// `GET /v1/me/exports/{export_id}`: one page of the acting subject's own
/// export under the permit of its `export.read` decision.
pub(crate) async fn read_export_route(
    gateway: &Gateway,
    authority: OperationAuthority<ReadExportOperation>,
    export_id: &str,
    raw_query: Option<&str>,
) -> Response {
    let Some(export_id) = canonical_ulid(export_id).map(EventId::from_ulid) else {
        return invalid_export_request("the path names no canonical export ID").into_response();
    };
    let position = match page_position(export_id, raw_query) {
        Ok(position) => position,
        Err(problem) => return problem.into_response(),
    };
    match authority.authorize(gateway, None).await {
        Ok(permit) => read_export_page(gateway, permit, export_id, position).await,
        Err(error) => error.into_response(),
    }
}

/// The position a raw query continues of `export_id`; a cursor of another
/// export is refused.
fn page_position(
    export_id: EventId,
    raw_query: Option<&str>,
) -> Result<Option<SubjectExportCursorV1>, ProblemV1> {
    match parse_page_cursor(raw_query)? {
        Some((bound, position)) if bound == export_id => Ok(Some(position)),
        Some(_) => Err(invalid_export_request("the cursor names another export")),
        None => Ok(None),
    }
}

/// The page at `position` of `export_id`.
async fn read_export_page(
    gateway: &Gateway,
    permit: crate::GatewayOperationPermitV1,
    export_id: EventId,
    position: Option<SubjectExportCursorV1>,
) -> Response {
    let gateway = gateway.clone();
    run_detached(|abandoned| async move {
        gateway
            .read_subject_export_unless(permit, export_id, position, &abandoned)
            .await
    })
    .await
    .map_or_else(export_problem, |page| {
        export_resource(&page).map_or_else(preview_internal_failure, |resource| {
            (StatusCode::OK, Json(resource)).into_response()
        })
    })
}

/// The `200` of the member bytes `bytes`.
fn export_member_response(bytes: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static(MEMBER_MEDIA_TYPE),
        )],
        bytes,
    )
        .into_response()
}

/// `GET /v1/me/exports/{export_id}/members/{member_index}`: the bytes of one
/// member of the acting subject's own export under the permit of its
/// `export.member.read` decision.
pub(crate) async fn read_export_member_route(
    gateway: &Gateway,
    authority: OperationAuthority<ReadExportMemberOperation>,
    export_id: &str,
    member_index: &str,
) -> Response {
    let Some((export_id, index)) = canonical_ulid(export_id)
        .map(EventId::from_ulid)
        .zip(canonical_decimal(member_index, MAX_MEMBER_INDEX))
    else {
        return invalid_export_request("the path names no export member").into_response();
    };
    match authority.authorize(gateway, None).await {
        Ok(permit) => {
            let gateway = gateway.clone();
            run_detached(|abandoned| async move {
                gateway
                    .read_subject_export_member_unless(permit, export_id, index, &abandoned)
                    .await
            })
            .await
            .map_or_else(export_problem, export_member_response)
        }
        Err(error) => error.into_response(),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
