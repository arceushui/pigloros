//! Calls passed on to the Gateway, each sent at most once.

use std::{
    future::Future as _,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::{to_bytes, Body, Bytes, HttpBody},
    extract::Request,
    http::{header, HeaderMap, HeaderName, StatusCode, Uri, Version},
    response::Response,
};
use http_body::Frame;
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::TokioExecutor,
};
use tokio::time::{sleep, timeout, Sleep};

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
        // A new connection for each call: a request is never sent twice, as only a call on a
        // kept connection is retried.
        let client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .build(HttpConnector::new());
        Self {
            address,
            answer_timeout,
            client,
        }
    }

    /// Send `request` on, and stream the answer back; an answer whose data stops coming for
    /// the answer timeout ends with an error.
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
                let body = EndWhenStalled::new(Body::new(body), self.answer_timeout);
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

/// An answer body that fails once no data has come from the Gateway for `limit`. Only the wait
/// for the Gateway counts, not the time the browser takes to read.
pub(crate) struct EndWhenStalled {
    body: Body,
    limit: Duration,
    waiting: Option<Pin<Box<Sleep>>>,
}

impl EndWhenStalled {
    pub(crate) const fn new(body: Body, limit: Duration) -> Self {
        Self {
            body,
            limit,
            waiting: None,
        }
    }
}

impl HttpBody for EndWhenStalled {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(context);
        if frame.is_ready() {
            self.waiting = None;
            return frame;
        }
        let limit = self.limit;
        self.waiting
            .get_or_insert_with(|| Box::pin(sleep(limit)))
            .as_mut()
            .poll(context)
            .map(|()| {
                Some(Err(axum::Error::new(io::Error::from(
                    io::ErrorKind::TimedOut,
                ))))
            })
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
