//! Client-side completion transport for `pos authoring-helper`.
//!
//! Enforces strict 30-second wall-clock timeout, zero HTTP redirects, and
//! bounded 128 KiB streaming output caps.

use std::{future::Future, pin::Pin, time::Duration};

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode, Uri},
};
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::TokioExecutor,
};
use serde_json::{json, Value as JsonValue};
use tokio::time::{timeout_at, Instant};

use super::{
    config::{HostedHttpConfig, LocalHttpConfig},
    validate::MAX_MODEL_OUTPUT_BYTES,
    AuthoringError,
};

/// Wall-clock timeout for a single completion call (30 seconds).
pub(crate) const COMPLETION_TIMEOUT: Duration = Duration::from_secs(30);

/// Serialized outbound completion request.
#[derive(Clone, Debug)]
pub(crate) struct CompletionRequest {
    pub(crate) system_prompt: String,
    pub(crate) user_prompt: String,
    pub(crate) model_id: String,
    pub(crate) max_output_tokens: u32,
}

impl CompletionRequest {
    /// Serialized OpenAI-compatible chat-completions JSON body.
    pub(crate) fn serialized_body(&self) -> Vec<u8> {
        let payload = json!({
            "model": self.model_id,
            "max_tokens": self.max_output_tokens,
            "temperature": 0,
            "response_format": { "type": "json_object" },
            "messages": [
                { "role": "system", "content": self.system_prompt },
                { "role": "user", "content": self.user_prompt },
            ],
        });
        serde_json::to_vec(&payload).unwrap_or_default()
    }
}

/// Raw bounded model output together with optional provider-reported token usage.
#[derive(Clone, Debug)]
pub(crate) struct CompletionResponse {
    pub(crate) raw_output: Vec<u8>,
    pub(crate) input_tokens: Option<u64>,
    pub(crate) output_tokens: Option<u64>,
}

/// Target completion endpoint selected by `ActiveProvider`.
#[derive(Clone, Debug)]
pub(crate) enum CompletionTarget<'a> {
    LocalHttp(&'a LocalHttpConfig),
    HostedHttp(&'a HostedHttpConfig),
}

pub(crate) type CompletionFuture<'a> =
    Pin<Box<dyn Future<Output = Result<CompletionResponse, AuthoringError>> + Send + 'a>>;

/// Abstract completion transport so tests can exercise hosted policy,
/// spend-ledger reservation/reconciliation, timeouts, and disconnects in-process.
pub(crate) trait CompletionTransport: Send + Sync {
    fn supports_hosted(&self) -> bool {
        true
    }

    fn complete<'a>(
        &'a self,
        target: CompletionTarget<'a>,
        request: &'a CompletionRequest,
    ) -> CompletionFuture<'a>;
}

/// Loopback HTTP completion client using `hyper-util` (zero redirects, 30s timeout,
/// 128 KiB streaming cap).
#[derive(Clone)]
pub(crate) struct LoopbackCompletionTransport {
    client: Client<HttpConnector, Body>,
}

impl LoopbackCompletionTransport {
    pub(crate) fn new() -> Self {
        let client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .build(HttpConnector::new());
        Self { client }
    }

    async fn call_local_http(
        &self,
        config: &LocalHttpConfig,
        request: &CompletionRequest,
    ) -> Result<CompletionResponse, AuthoringError> {
        let base = config.base_url.trim_end_matches('/');
        let uri: Uri = format!("{base}/v1/chat/completions")
            .parse()
            .map_err(|error| {
                AuthoringError::new(
                    "invalid-provider-config",
                    format!("invalid local_http completion URL: {error}"),
                )
            })?;
        let body = request.serialized_body();
        let http_req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .map_err(|error| {
                AuthoringError::new(
                    "provider-unavailable",
                    format!("failed to construct completion request: {error}"),
                )
            })?;
        let deadline = Instant::now() + COMPLETION_TIMEOUT;
        let response = timeout_at(deadline, self.client.request(http_req))
            .await
            .map_err(|_| {
                AuthoringError::new(
                    "provider-timeout",
                    "local authoring provider timed out before responding",
                )
            })?
            .map_err(|error| {
                AuthoringError::new(
                    "provider-unavailable",
                    format!("local authoring provider request failed: {error}"),
                )
            })?;
        let status = response.status();
        if status.is_redirection() {
            return Err(AuthoringError::new(
                "provider-unavailable",
                "HTTP redirects are forbidden on authoring completion calls",
            ));
        }
        if status != StatusCode::OK {
            return Err(AuthoringError::new(
                "provider-unavailable",
                format!("authoring provider returned HTTP {}", status.as_u16()),
            ));
        }
        // Allow small JSON envelope overhead around the 128 KiB model output cap.
        let envelope_cap = MAX_MODEL_OUTPUT_BYTES.saturating_add(16_384);
        let bytes = timeout_at(
            deadline,
            to_bytes(Body::new(response.into_body()), envelope_cap),
        )
        .await
        .map_err(|_| {
            AuthoringError::new(
                "provider-timeout",
                "local authoring provider timed out while streaming output",
            )
        })?
        .map_err(|_| {
            AuthoringError::new(
                "output-too-large",
                format!("authoring provider response exceeded {MAX_MODEL_OUTPUT_BYTES} bytes"),
            )
        })?;
        extract_completion_response(&bytes)
    }
}

impl CompletionTransport for LoopbackCompletionTransport {
    fn supports_hosted(&self) -> bool {
        false
    }

    fn complete<'a>(
        &'a self,
        target: CompletionTarget<'a>,
        request: &'a CompletionRequest,
    ) -> CompletionFuture<'a> {
        Box::pin(async move {
            match target {
                CompletionTarget::LocalHttp(cfg) => self.call_local_http(cfg, request).await,
                CompletionTarget::HostedHttp(cfg) => Err(AuthoringError::new(
                    "provider-unavailable",
                    format!(
                        "hosted HTTPS completion transport for vendor {} is not configured in this build",
                        cfg.vendor_id
                    ),
                )),
            }
        })
    }
}

/// Extract the draft JSON bytes and optional token counts from either an
/// OpenAI-compatible `choices[0].message.content` envelope or a raw JSON object.
pub(crate) fn extract_completion_response(
    bytes: &[u8],
) -> Result<CompletionResponse, AuthoringError> {
    if let Ok(parsed) = serde_json::from_slice::<JsonValue>(bytes) {
        if let Some(content) = parsed
            .get("choices")
            .and_then(JsonValue::as_array)
            .and_then(|choices| choices.first())
            .and_then(|choice| choice.get("message"))
            .and_then(|message| message.get("content"))
            .and_then(JsonValue::as_str)
        {
            if content.len() > MAX_MODEL_OUTPUT_BYTES {
                return Err(AuthoringError::new(
                    "output-too-large",
                    format!("model output exceeds maximum {MAX_MODEL_OUTPUT_BYTES} UTF-8 bytes"),
                ));
            }
            let usage = parsed.get("usage");
            let input_tokens = usage
                .and_then(|u| u.get("prompt_tokens"))
                .and_then(JsonValue::as_u64);
            let output_tokens = usage
                .and_then(|u| u.get("completion_tokens"))
                .and_then(JsonValue::as_u64);
            return Ok(CompletionResponse {
                raw_output: content.as_bytes().to_vec(),
                input_tokens,
                output_tokens,
            });
        }
    }
    if bytes.len() > MAX_MODEL_OUTPUT_BYTES {
        return Err(AuthoringError::new(
            "output-too-large",
            format!("model output exceeds maximum {MAX_MODEL_OUTPUT_BYTES} UTF-8 bytes"),
        ));
    }
    Ok(CompletionResponse {
        raw_output: bytes.to_vec(),
        input_tokens: None,
        output_tokens: None,
    })
}
