//! Calls passed on to the Gateway, each sent at most once.

use std::{net::SocketAddr, time::Duration};

use axum::{
    body::{to_bytes, Body},
    extract::Request,
    http::{header, HeaderMap, HeaderName, StatusCode, Uri, Version},
    response::Response,
};
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::TokioExecutor,
};
use tokio::time::timeout;

use super::server::{problem, refused, MAX_BODY_BYTES};

const WEB_PROBLEMS: &str = "urn:pigloros:web:v1:problem:";
/// Headers that describe one connection, so they are not passed to the other one.
const CONNECTION_HEADERS: [&str; 10] = [
    "connection",
    "expect",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// The Gateway behind the web server.
pub(crate) struct Gateway {
    address: SocketAddr,
    answer_timeout: Duration,
    client: Client<HttpConnector, Body>,
}

impl Gateway {
    /// Reach the Gateway at `address`, waiting `answer_timeout` for each answer.
    pub(crate) fn new(address: SocketAddr, answer_timeout: Duration) -> Self {
        // A new connection for each call and no retry: a request is never sent twice.
        let client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .retry_canceled_requests(false)
            .build(HttpConnector::new());
        Self {
            address,
            answer_timeout,
            client,
        }
    }

    /// Send `request` on, and stream the answer back.
    pub(crate) async fn forward(&self, request: Request) -> Response {
        let (mut parts, body) = request.into_parts();
        let read = timeout(self.answer_timeout, to_bytes(body, MAX_BODY_BYTES)).await;
        let Ok(Ok(body)) = read else {
            return refused(StatusCode::BAD_REQUEST, "the request body did not arrive");
        };
        // A target that does not parse has no host, so the client sends nothing.
        parts.uri =
            Uri::try_from(format!("http://{}{}", self.address, parts.uri)).unwrap_or_default();
        parts.version = Version::HTTP_11;
        remove_connection_headers(&mut parts.headers);
        let call = self
            .client
            .request(Request::from_parts(parts, Body::from(body)));
        let sent = timeout(self.answer_timeout, call).await;
        match sent {
            Ok(Ok(answer)) => {
                let (mut parts, body) = answer.into_parts();
                remove_connection_headers(&mut parts.headers);
                Response::from_parts(parts, Body::new(body))
            }
            Ok(Err(error)) if error.is_connect() => problem(
                StatusCode::BAD_GATEWAY,
                (WEB_PROBLEMS, "gateway-not-reached", true),
                "the Gateway was not reached, nothing was sent",
            ),
            Ok(Err(_)) | Err(_) => problem(
                StatusCode::GATEWAY_TIMEOUT,
                (WEB_PROBLEMS, "gateway-outcome-unknown", true),
                "sent, no answer, the outcome is unknown",
            ),
        }
    }
}

/// Remove the headers of one connection, those its `Connection` header names included.
pub(crate) fn remove_connection_headers(headers: &mut HeaderMap) {
    let named = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse::<HeaderName>().ok())
        .collect::<Vec<_>>();
    for name in named {
        headers.remove(name);
    }
    for name in CONNECTION_HEADERS {
        headers.remove(name);
    }
}
