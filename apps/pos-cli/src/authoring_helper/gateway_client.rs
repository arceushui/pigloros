//! Strictly read-only loopback HTTP client for `GET /v1/session` and
//! `GET /v1/authoring-context`.
//!
//! Contains zero Gateway mutating HTTP methods (`POST`/`PUT`/`PATCH`/`DELETE`),
//! enforcing the out-of-authority boundary by construction.

use std::{net::SocketAddr, time::Duration};

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode, Uri},
};
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::TokioExecutor,
};
use serde_json::{json, Value as JsonValue};
use tokio::time::timeout;

use crate::starter_worlds::bind::GatewayBindingContext;

use super::AuthoringError;

const MAX_GATEWAY_RESPONSE_BYTES: usize = 1_048_576;
const GATEWAY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Authenticated read-only snapshot fetched directly from the local Gateway.
#[derive(Clone, Debug)]
pub(crate) struct AuthenticatedGatewaySnapshot {
    pub(crate) gateway_mode: String,
    pub(crate) gateway_network: String,
    pub(crate) governance_record_id: Option<String>,
    pub(crate) granted_consents: Vec<String>,
    pub(crate) admitted_plugins: Vec<(String, String)>,
    pub(crate) world_bodies: Vec<String>,
    pub(crate) binding_context: GatewayBindingContext,
}

impl AuthenticatedGatewaySnapshot {
    /// Deterministic JSON summary of host authoring context included in the
    /// outbound model prompt (and counted in pre-call spend estimation).
    pub(crate) fn authoring_context_summary(&self) -> String {
        let plugins: Vec<JsonValue> = self
            .admitted_plugins
            .iter()
            .map(|(plugin_id, version)| json!({ "plugin_id": plugin_id, "version": version }))
            .collect();
        json!({
            "governance_record_id": self.governance_record_id,
            "granted_consents": self.granted_consents,
            "admitted_plugins": plugins,
            "world_bodies": self.world_bodies,
        })
        .to_string()
    }
}

/// Read-only loopback Gateway client used by `pos authoring-helper serve`.
#[derive(Clone)]
pub(crate) struct ReadOnlyGatewayClient {
    address: SocketAddr,
    client: Client<HttpConnector, Body>,
}

impl ReadOnlyGatewayClient {
    /// Create a read-only client targeting a loopback Gateway socket address.
    ///
    /// # Errors
    /// Returns `invalid-gateway-address` if `address` is not loopback.
    pub(crate) fn new(address: SocketAddr) -> Result<Self, AuthoringError> {
        if !address.ip().is_loopback() {
            return Err(AuthoringError::new(
                "invalid-gateway-address",
                "Gateway address must be a loopback address",
            ));
        }
        let client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .build(HttpConnector::new());
        Ok(Self { address, client })
    }

    /// Fetch `GET /v1/session` and `GET /v1/authoring-context` forwarding
    /// `x-piglor-actor-entity` so Gateway policy and binding context come
    /// strictly from the host rather than caller-supplied flags.
    ///
    /// # Errors
    /// Returns [`AuthoringError`] on connectivity, status, JSON, or binding
    /// validation failures.
    pub(crate) async fn fetch_snapshot(
        &self,
        actor_entity_id: &str,
    ) -> Result<AuthenticatedGatewaySnapshot, AuthoringError> {
        let session_bytes = self.get_json("/v1/session", actor_entity_id).await?;
        let context_bytes = self
            .get_json("/v1/authoring-context", actor_entity_id)
            .await?;

        let session_value: JsonValue = serde_json::from_slice(&session_bytes).map_err(|error| {
            AuthoringError::new(
                "gateway-invalid-response",
                format!("failed to parse /v1/session JSON: {error}"),
            )
        })?;
        let context_value: JsonValue = serde_json::from_slice(&context_bytes).map_err(|error| {
            AuthoringError::new(
                "gateway-invalid-response",
                format!("failed to parse /v1/authoring-context JSON: {error}"),
            )
        })?;
        let mode_profile = session_value
            .get("mode_profile")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| {
                AuthoringError::new(
                    "gateway-invalid-response",
                    "Gateway /v1/session response is missing mode_profile",
                )
            })?;
        let gateway_mode = mode_profile
            .get("mode")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                AuthoringError::new(
                    "gateway-invalid-response",
                    "Gateway /v1/session mode_profile is missing mode",
                )
            })?
            .to_owned();
        let gateway_network = mode_profile
            .get("network")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                AuthoringError::new(
                    "gateway-invalid-response",
                    "Gateway /v1/session mode_profile is missing network",
                )
            })?
            .to_owned();

        let binding_context =
            GatewayBindingContext::from_gateway_json(&session_bytes, &context_bytes)
                .map_err(|error| AuthoringError::new(error.code(), error.detail()))?;

        let governance_record_id = context_value
            .get("governance_record_id")
            .and_then(JsonValue::as_str)
            .map(str::to_owned);
        let granted_consents = session_value
            .get("consents")
            .and_then(JsonValue::as_array)
            .into_iter()
            .flatten()
            .filter(|entry| entry.get("state").and_then(JsonValue::as_str) == Some("granted"))
            .filter_map(|entry| entry.get("consent_ref").and_then(JsonValue::as_str))
            .map(str::to_owned)
            .collect();
        let admitted_plugins = context_value
            .get("admitted_plugins")
            .and_then(JsonValue::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let id = entry.get("plugin_id").and_then(JsonValue::as_str)?;
                let ver = entry.get("version").and_then(JsonValue::as_str)?;
                Some((id.to_owned(), ver.to_owned()))
            })
            .collect();
        let world_bodies = context_value
            .get("world_bodies")
            .and_then(JsonValue::as_array)
            .into_iter()
            .flatten()
            .filter_map(JsonValue::as_str)
            .map(str::to_owned)
            .collect();

        Ok(AuthenticatedGatewaySnapshot {
            gateway_mode,
            gateway_network,
            governance_record_id,
            granted_consents,
            admitted_plugins,
            world_bodies,
            binding_context,
        })
    }

    async fn get_json(&self, path: &str, actor_entity_id: &str) -> Result<Vec<u8>, AuthoringError> {
        let host = self.address.to_string();
        let uri: Uri = format!("http://{host}{path}").parse().map_err(|error| {
            AuthoringError::new(
                "invalid-gateway-address",
                format!("invalid Gateway URI: {error}"),
            )
        })?;
        let request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::HOST, host)
            .header("x-piglor-actor-entity", actor_entity_id)
            .body(Body::empty())
            .map_err(|error| {
                AuthoringError::new(
                    "gateway-unavailable",
                    format!("failed to build Gateway GET request: {error}"),
                )
            })?;
        let response = timeout(GATEWAY_READ_TIMEOUT, self.client.request(request))
            .await
            .map_err(|_| {
                AuthoringError::new(
                    "gateway-unavailable",
                    format!("timed out reading {path} from Gateway"),
                )
            })?
            .map_err(|error| {
                AuthoringError::new(
                    "gateway-unavailable",
                    format!("failed to reach Gateway {path}: {error}"),
                )
            })?;
        let status = response.status();
        let body = timeout(
            GATEWAY_READ_TIMEOUT,
            to_bytes(Body::new(response.into_body()), MAX_GATEWAY_RESPONSE_BYTES),
        )
        .await
        .map_err(|_| {
            AuthoringError::new(
                "gateway-unavailable",
                format!("timed out reading {path} response body"),
            )
        })?
        .map_err(|error| {
            AuthoringError::new(
                "gateway-invalid-response",
                format!("failed to read {path} response body: {error}"),
            )
        })?;
        if status != StatusCode::OK {
            let code = if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                "unauthorized"
            } else {
                "gateway-unavailable"
            };
            return Err(AuthoringError::new(
                code,
                format!("Gateway GET {path} returned HTTP {}", status.as_u16()),
            ));
        }
        Ok(body.to_vec())
    }
}
