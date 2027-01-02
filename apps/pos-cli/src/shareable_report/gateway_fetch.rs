//! Loopback Gateway v1 HTTP reader enforcing Client Cache rule 3
//! (`redaction_generation` pinning and abort-and-drop on mid-export erasure).

use std::net::SocketAddr;

use axum::body::{to_bytes, Body};
use axum::http::{Method, Request, StatusCode, Uri};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::Value as JsonValue;

use super::cbor::ReportError;

/// Maximum single Gateway JSON response body buffered during export (8 MiB).
const MAX_GATEWAY_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Maximum paginated event pages read per Timeline.
const MAX_EVENT_PAGES: usize = 256;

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

struct LoopbackGateway<'a> {
    addr: SocketAddr,
    actor: &'a str,
    client: Client<HttpConnector, Body>,
}

impl<'a> LoopbackGateway<'a> {
    fn new(addr: SocketAddr, actor: &'a str) -> Self {
        Self {
            addr,
            actor,
            client: Client::builder(TokioExecutor::new()).build_http(),
        }
    }

    async fn send_get(&self, path: &str) -> Result<(StatusCode, Vec<u8>), ReportError> {
        let uri: Uri = format!("http://{}{path}", self.addr)
            .parse()
            .map_err(|err| ReportError::new("invalid-uri", format!("bad URI {path}: {err}")))?;
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header("x-piglor-actor-entity", self.actor)
            .body(Body::empty())
            .map_err(|err| ReportError::new("http-build-error", err.to_string()))?;
        let resp = self
            .client
            .request(req)
            .await
            .map_err(|err| ReportError::new("gateway-unreachable", err.to_string()))?;
        let status = resp.status();
        let body = to_bytes(Body::new(resp.into_body()), MAX_GATEWAY_BODY_BYTES)
            .await
            .map_err(|err| ReportError::new("gateway-body-too-large", err.to_string()))?;
        Ok((status, body.to_vec()))
    }

    async fn get_json(&self, path: &str) -> Result<JsonValue, ReportError> {
        let (status, bytes) = self.send_get(path).await?;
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

    async fn get_timeline_events(
        &self,
        timeline_id: &str,
        at_seq: u64,
    ) -> Result<Option<Vec<JsonValue>>, ReportError> {
        let mut collected = Vec::new();
        let mut next_from: Option<u64> = None;
        for _ in 0..MAX_EVENT_PAGES {
            let path = next_from.map_or_else(
                || format!("/v1/timelines/{timeline_id}/events"),
                |seq| format!("/v1/timelines/{timeline_id}/events?from_seq={seq}"),
            );
            let (status, bytes) = self.send_get(&path).await?;
            if status == StatusCode::FORBIDDEN || status == StatusCode::GONE {
                let is_deleted = serde_json::from_slice::<JsonValue>(&bytes)
                    .ok()
                    .and_then(|v| v.get("code").and_then(JsonValue::as_str).map(str::to_owned))
                    .is_some_and(|code| code == "deleted");
                if is_deleted {
                    return Ok(None);
                }
                return Err(ReportError::new(
                    "gateway-unauthorized",
                    format!("GET {path} refused with HTTP {}", status.as_u16()),
                ));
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
            let page: JsonValue = serde_json::from_slice(&bytes).map_err(|err| {
                ReportError::new("gateway-invalid-json", format!("GET {path}: {err}"))
            })?;
            if let Some(items) = page.get("events").and_then(JsonValue::as_array) {
                for ev in items {
                    if ev.get("seq").and_then(JsonValue::as_u64).unwrap_or(0) <= at_seq {
                        collected.push(ev.clone());
                    }
                }
            }
            match page.get("next_from_seq").and_then(JsonValue::as_u64) {
                Some(seq) if seq <= at_seq => {
                    if next_from.is_some_and(|prev| seq <= prev) {
                        return Err(ReportError::new(
                            "timeline-pagination-stalled",
                            format!("non-advancing next_from_seq {seq} for {timeline_id}"),
                        ));
                    }
                    next_from = Some(seq);
                }
                _ => return Ok(Some(collected)),
            }
        }
        Err(ReportError::new(
            "timeline-pagination-limit",
            format!(
                "timeline {timeline_id} exceeded {MAX_EVENT_PAGES} pages before at_seq {at_seq}"
            ),
        ))
    }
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
    let gw = LoopbackGateway::new(gateway_addr, actor_entity_id);

    let open_ctx = gw.get_json("/v1/authoring-context").await?;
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
    let preview = gw.get_json(&preview_path).await?;
    let evidence = gw.get_json(&evidence_path).await?;

    let room_ref = preview
        .get("inputs")
        .and_then(|i| i.get("scenario_room"))
        .ok_or_else(|| {
            ReportError::new("invalid-preview", "preview missing inputs.scenario_room")
        })?;
    let room_id = room_ref
        .get("id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ReportError::new("invalid-preview", "scenario_room missing id"))?;
    let room_rev = room_ref
        .get("revision")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| ReportError::new("invalid-preview", "scenario_room missing revision"))?;
    let room_revision = gw
        .get_json(&format!(
            "/v1/scenario-rooms/{room_id}/revisions/{room_rev}"
        ))
        .await?;

    let ensemble_id = evidence
        .get("ensemble_id")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| ReportError::new("invalid-evidence", "evidence missing ensemble_id"))?;
    let ensemble = gw.get_json(&format!("/v1/ensembles/{ensemble_id}")).await?;

    let mut timelines = Vec::new();
    for (timeline_id, role, at_seq) in collect_timeline_refs(&ensemble)? {
        let events = gw.get_timeline_events(&timeline_id, at_seq).await?;
        timelines.push(FetchedTimeline {
            timeline_id,
            role,
            at_seq,
            events,
        });
    }

    let replay = match replay_id {
        Some(id) => Some(gw.get_json(&format!("/v1/replays/{id}")).await?),
        None => None,
    };

    verify_closing_bracket(
        &gw,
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
    gw: &LoopbackGateway<'_>,
    pinned_gen: u64,
    preview_path: &str,
    evidence_path: &str,
    preview: &JsonValue,
    evidence: &JsonValue,
) -> Result<(), ReportError> {
    let close_ctx = gw.get_json("/v1/authoring-context").await?;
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

    let close_preview = gw.get_json(preview_path).await?;
    let close_evidence = gw.get_json(evidence_path).await?;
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
    if let Some(parent_cut) = ensemble.get("parent_cut") {
        if let Some(factual_id) = parent_cut.get("timeline_id").and_then(JsonValue::as_str) {
            let at_seq = parent_cut
                .get("seq")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0);
            out.push((factual_id.to_string(), 0, at_seq));
        }
    }
    let horizon = ensemble
        .get("horizon_ticks")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    if let Some(forks) = ensemble.get("forks").and_then(JsonValue::as_array) {
        for fork in forks {
            let Some(tid) = fork.get("timeline_id").and_then(JsonValue::as_str) else {
                continue;
            };
            let role = match fork.get("condition").and_then(JsonValue::as_str) {
                Some("adversarial") => 2,
                _ => 1,
            };
            let at_seq = fork
                .get("recomputed_through_tick")
                .and_then(JsonValue::as_u64)
                .unwrap_or(horizon);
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
