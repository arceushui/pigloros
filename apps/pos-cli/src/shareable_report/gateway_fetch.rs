//! Loopback Gateway v1 HTTP reader enforcing Client Cache rule 3
//! (`redaction_generation` pinning and abort-and-drop on mid-export erasure).

use std::net::SocketAddr;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::Value as JsonValue;

use super::cbor::ReportError;

/// Maximum single Gateway JSON response body buffered during export (8 MiB).
const MAX_GATEWAY_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Raw snapshot fetched from Gateway v1 within one pinned `redaction_generation`.
#[derive(Debug, Clone)]
pub(crate) struct FetchedPreviewSnapshot {
    pub(crate) redaction_generation: u64,
    pub(crate) preview: JsonValue,
    pub(crate) evidence: JsonValue,
    pub(crate) room_revision: JsonValue,
    pub(crate) ensemble: JsonValue,
    pub(crate) replay: Option<JsonValue>,
    pub(crate) timelines: Vec<FetchedTimeline>,
}

/// Fetched events (or `403 deleted` evidence-missing status) for one Timeline.
#[derive(Debug, Clone)]
pub(crate) struct FetchedTimeline {
    pub(crate) timeline_id: String,
    pub(crate) role: u64,
    pub(crate) at_seq: u64,
    pub(crate) events: Option<Vec<JsonValue>>,
}

/// Fetch one Decision Preview closure from a loopback Gateway v1 instance while
/// enforcing Client Cache rule 3 (`redaction_generation` opening/closing bracket
/// and closing re-read of preview + evidence).
pub(crate) async fn fetch_preview_snapshot(
    gateway_addr: SocketAddr,
    actor_entity_id: &str,
    preview_id: &str,
    replay_id: Option<&str>,
) -> Result<FetchedPreviewSnapshot, ReportError> {
    if !gateway_addr.ip().is_loopback() {
        return Err(ReportError::new(
            "gateway-not-loopback",
            "shareable report exporter only reads loopback Gateway addresses",
        ));
    }

    // Opening bracket: pin store-wide redaction_generation via /v1/authoring-context.
    let open_ctx = get_json(gateway_addr, "/v1/authoring-context", actor_entity_id).await?;
    let pinned_gen = open_ctx
        .get("redaction_generation")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ReportError::new(
                "missing-redaction-generation",
                "GET /v1/authoring-context omitted redaction_generation",
            )
        })?;

    let preview_path = format!("/v1/decision-previews/{preview_id}");
    let evidence_path = format!("/v1/decision-previews/{preview_id}/evidence");
    let preview = get_json(gateway_addr, &preview_path, actor_entity_id).await?;
    let evidence = get_json(gateway_addr, &evidence_path, actor_entity_id).await?;

    let room_id = preview
        .get("room_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ReportError::new("invalid-preview", "preview missing room_id"))?;
    let room_rev = preview
        .get("room_revision")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| ReportError::new("invalid-preview", "preview missing room_revision"))?;
    let room_path = format!("/v1/scenario-rooms/{room_id}/revisions/{room_rev}");
    let room_revision = get_json(gateway_addr, &room_path, actor_entity_id).await?;

    let ensemble_id = preview
        .get("ensemble_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ReportError::new("invalid-preview", "preview missing ensemble_id"))?;
    let ensemble_path = format!("/v1/ensembles/{ensemble_id}");
    let ensemble = get_json(gateway_addr, &ensemble_path, actor_entity_id).await?;

    let mut timelines = Vec::new();
    for (timeline_id, role, at_seq) in collect_timeline_refs(&ensemble)? {
        let ev_path = format!("/v1/timelines/{timeline_id}/events");
        let events = get_timeline_events(gateway_addr, &ev_path, actor_entity_id).await?;
        timelines.push(FetchedTimeline {
            timeline_id,
            role,
            at_seq,
            events,
        });
    }

    let replay = match replay_id {
        Some(id) => {
            let r_path = format!("/v1/replays/{id}");
            Some(get_json(gateway_addr, &r_path, actor_entity_id).await?)
        }
        None => None,
    };

    verify_closing_bracket(
        gateway_addr,
        actor_entity_id,
        pinned_gen,
        &preview_path,
        &evidence_path,
        &preview,
        &evidence,
    )
    .await?;

    Ok(FetchedPreviewSnapshot {
        redaction_generation: pinned_gen,
        preview,
        evidence,
        room_revision,
        ensemble,
        replay,
        timelines,
    })
}

async fn verify_closing_bracket(
    gateway_addr: SocketAddr,
    actor_entity_id: &str,
    pinned_gen: u64,
    preview_path: &str,
    evidence_path: &str,
    preview: &JsonValue,
    evidence: &JsonValue,
) -> Result<(), ReportError> {
    let close_ctx = get_json(gateway_addr, "/v1/authoring-context", actor_entity_id).await?;
    let close_gen = close_ctx
        .get("redaction_generation")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            ReportError::new(
                "missing-redaction-generation",
                "closing GET /v1/authoring-context omitted redaction_generation",
            )
        })?;
    if close_gen != pinned_gen {
        return Err(ReportError::new(
            "erasure-race-aborted",
            format!("redaction_generation changed mid-export ({pinned_gen} -> {close_gen})"),
        ));
    }

    let close_preview = get_json(gateway_addr, preview_path, actor_entity_id).await?;
    let close_evidence = get_json(gateway_addr, evidence_path, actor_entity_id).await?;
    if preview_drifted(preview, &close_preview) || preview_drifted(evidence, &close_evidence) {
        return Err(ReportError::new(
            "erasure-race-aborted",
            "preview state, availability, provenance digest, or calibration changed mid-export",
        ));
    }
    Ok(())
}

fn preview_drifted(before: &JsonValue, after: &JsonValue) -> bool {
    for key in ["state", "availability", "calibration"] {
        if before.get(key) != after.get(key) {
            return true;
        }
    }
    let before_digest = before.get("provenance").and_then(|p| p.get("digest"));
    let after_digest = after.get("provenance").and_then(|p| p.get("digest"));
    before_digest != after_digest
}

fn collect_timeline_refs(ensemble: &JsonValue) -> Result<Vec<(String, u64, u64)>, ReportError> {
    let mut out = Vec::new();
    if let Some(factual_id) = ensemble
        .get("factual_timeline_id")
        .and_then(JsonValue::as_str)
    {
        let at_seq = ensemble
            .get("factual_at_seq")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        out.push((factual_id.to_string(), 0, at_seq));
    }
    if let Some(forks) = ensemble.get("forks").and_then(JsonValue::as_array) {
        for fork in forks {
            let tid = fork
                .get("timeline_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| ReportError::new("invalid-ensemble", "fork missing timeline_id"))?;
            let role = match fork.get("kind").and_then(JsonValue::as_str) {
                Some("adversarial" | "adversarial-fork") => 2,
                _ => 1,
            };
            let at_seq = fork.get("at_seq").and_then(JsonValue::as_u64).unwrap_or(0);
            out.push((tid.to_string(), role, at_seq));
        }
    }
    if out.is_empty() {
        return Err(ReportError::new(
            "invalid-ensemble",
            "ensemble contains no factual or fork timelines",
        ));
    }
    Ok(out)
}

async fn get_timeline_events(
    addr: SocketAddr,
    path: &str,
    actor_entity_id: &str,
) -> Result<Option<Vec<JsonValue>>, ReportError> {
    let (status, bytes) = send_get(addr, path, actor_entity_id).await?;
    if status == StatusCode::FORBIDDEN || status == StatusCode::GONE {
        return Ok(None);
    }
    if status == StatusCode::CONFLICT {
        return Err(ReportError::new(
            "erasure-race-aborted",
            format!("GET {path} returned 409 conflict mid-export"),
        ));
    }
    if status != StatusCode::OK {
        return Err(ReportError::new(
            "gateway-http-error",
            format!("GET {path} returned HTTP {}", status.as_u16()),
        ));
    }
    let parsed: JsonValue = serde_json::from_slice(&bytes)
        .map_err(|err| ReportError::new("gateway-invalid-json", format!("GET {path}: {err}")))?;
    let events = parsed
        .get("events")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(Some(events))
}

async fn get_json(
    addr: SocketAddr,
    path: &str,
    actor_entity_id: &str,
) -> Result<JsonValue, ReportError> {
    let (status, bytes) = send_get(addr, path, actor_entity_id).await?;
    if matches!(
        status,
        StatusCode::FORBIDDEN | StatusCode::GONE | StatusCode::CONFLICT
    ) {
        return Err(ReportError::new(
            "erasure-race-aborted",
            format!("GET {path} returned HTTP {} mid-export", status.as_u16()),
        ));
    }
    if status != StatusCode::OK {
        return Err(ReportError::new(
            "gateway-http-error",
            format!("GET {path} returned HTTP {}", status.as_u16()),
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|err| ReportError::new("gateway-invalid-json", format!("GET {path}: {err}")))
}

async fn send_get(
    addr: SocketAddr,
    path: &str,
    actor_entity_id: &str,
) -> Result<(StatusCode, Vec<u8>), ReportError> {
    let uri: Uri = format!("http://{addr}{path}")
        .parse()
        .map_err(|err| ReportError::new("invalid-uri", format!("bad URI {path}: {err}")))?;
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("x-piglor-actor-entity", actor_entity_id)
        .body(Body::empty())
        .map_err(|err| ReportError::new("http-build-error", err.to_string()))?;
    let client = Client::builder(TokioExecutor::new()).build_http();
    let resp = client
        .request(req)
        .await
        .map_err(|err| ReportError::new("gateway-unreachable", err.to_string()))?;
    let status = resp.status();
    let body = to_bytes(Body::new(resp.into_body()), MAX_GATEWAY_BODY_BYTES)
        .await
        .map_err(|err| ReportError::new("gateway-body-too-large", err.to_string()))?;
    Ok((status, body.to_vec()))
}
