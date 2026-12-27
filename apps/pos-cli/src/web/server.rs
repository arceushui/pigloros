//! The loopback web server: both loopback addresses, the request guard, the security headers,
//! the client files and the calls passed on to the Gateway.

use std::{future::IntoFuture as _, io, net::Ipv4Addr, net::Ipv6Addr, sync::Arc, time::Duration};

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Router,
};
use tokio::net::TcpListener;

use super::{
    client_folder::{plain_segment, ClientFolder},
    proxy::Gateway,
    quiet::QuietListener,
};

pub(crate) const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
/// The Gateway's own limit for a request body.
pub(crate) const MAX_BODY_BYTES: usize = 1_048_576;
pub(crate) const REFUSED_PAGE: &str = "Open PiglorOS from its icon, or type the address.\n";
const GATEWAY_PROBLEMS: &str = "urn:pigloros:gateway:v1:problem:";

/// The listeners of one port on both loopback addresses, as `localhost` may name either.
pub(crate) struct Listeners {
    ipv4: TcpListener,
    ipv6: TcpListener,
    port: u16,
}

impl Listeners {
    /// Listen on `port`, or on one free port for `0`.
    ///
    /// # Errors
    /// Fails unless both loopback addresses can be bound.
    pub(crate) async fn bind(port: u16) -> io::Result<Self> {
        let (ipv4, port) = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .and_then(|ipv4| {
                let local = ipv4.local_addr();
                local.map(|local| (ipv4, local.port()))
            })?;
        let ipv6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await?;
        Ok(Self { ipv4, ipv6, port })
    }

    pub(crate) const fn port(&self) -> u16 {
        self.port
    }

    /// Serve `app` on both addresses until one of them fails, ending each connection on which
    /// nothing moves for `quiet`.
    ///
    /// # Errors
    /// Returns the failure of a listener.
    pub(crate) async fn serve(self, app: Router, quiet: Duration) -> io::Result<()> {
        let ipv4 = axum::serve(QuietListener::new(self.ipv4, quiet), app.clone()).into_future();
        let ipv6 = axum::serve(QuietListener::new(self.ipv6, quiet), app).into_future();
        tokio::try_join!(ipv4, ipv6).map(drop)
    }
}

/// `own_routes` with the client files and the Gateway behind them, all behind the guard.
pub(crate) fn site_router(
    own_routes: Router,
    port: u16,
    client: ClientFolder,
    gateway: Gateway,
) -> Router {
    let client = Arc::new(client);
    let gateway = Arc::new(gateway);
    own_routes
        .fallback(move |request: Request| answer(client.clone(), gateway.clone(), request))
        .layer(middleware::from_fn_with_state(
            Arc::new(Guard::new(port)),
            guard,
        ))
}

async fn answer(client: Arc<ClientFolder>, gateway: Arc<Gateway>, request: Request) -> Response {
    if passed_on(request.uri().path()) {
        gateway.forward(request).await
    } else {
        client_file(&client, &request)
    }
}

fn client_file(client: &ClientFolder, request: &Request) -> Response {
    let Some(file) = client.file(request.uri().path()) else {
        return (StatusCode::NOT_FOUND, "Not found.\n").into_response();
    };
    if ![Method::GET, Method::HEAD].contains(request.method()) {
        let allow = [(header::ALLOW, "GET, HEAD")];
        return (StatusCode::METHOD_NOT_ALLOWED, allow).into_response();
    }
    let headers = [
        (header::CONTENT_TYPE, file.content_type),
        (header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY),
        (header::CACHE_CONTROL, "no-store"),
    ];
    (headers, file.bytes.clone()).into_response()
}

/// Whether the Gateway answers `path`.
fn passed_on(path: &str) -> bool {
    path == "/health" || path.starts_with("/v1/")
}

/// Whether only the client's own page may call `path`.
fn same_origin_only(path: &str) -> bool {
    path.starts_with("/v1/") || path.starts_with("/authoring/")
}

/// Whether `path` is one a person opens in a browser.
fn page(path: &str) -> bool {
    !passed_on(path) && !same_origin_only(path)
}

/// The names this server answers to, each with its own port; `localhost` is first.
struct Guard {
    hosts: [String; 3],
    origins: [String; 3],
}

impl Guard {
    fn new(port: u16) -> Self {
        let hosts = ["localhost", "127.0.0.1", "[::1]"].map(|name| format!("{name}:{port}"));
        let origins = hosts.clone().map(|host| format!("http://{host}"));
        Self { hosts, origins }
    }

    /// The answer to a request that is not passed to a route.
    fn refusal(&self, request: &Request) -> Option<Response> {
        malformed(request)
            .or_else(|| (!self.addressed(request)).then(|| origin_refused(request.uri().path())))
            .or_else(|| self.to_localhost(request))
    }

    /// Whether `Host`, `Origin` and `Sec-Fetch-Site` say the request is for this server and,
    /// if a browser sent it, comes from this server's own page or from the person.
    fn addressed(&self, request: &Request) -> bool {
        let text = |name: &str| {
            request
                .headers()
                .get(name)
                .map(|value| value.to_str().unwrap_or_default())
        };
        let own_page_only = same_origin_only(request.uri().path());
        text("host").is_some_and(|host| self.hosts.iter().any(|own| own == host))
            && text("origin").is_none_or(|origin| self.origins.iter().any(|own| own == origin))
            && text("sec-fetch-site")
                .is_none_or(|site| site == "same-origin" || (site == "none" && !own_page_only))
    }

    /// Send a page asked for at a loopback address on to `localhost`, so the browser keeps one
    /// store.
    fn to_localhost(&self, request: &Request) -> Option<Response> {
        let literal = request
            .headers()
            .get(header::HOST)
            .is_some_and(|host| host.as_bytes() != self.hosts[0].as_bytes());
        (literal && page(request.uri().path())).then(|| {
            let location = format!("{}{}", self.origins[0], request.uri());
            (
                StatusCode::TEMPORARY_REDIRECT,
                [(header::LOCATION, location)],
            )
                .into_response()
        })
    }
}

async fn guard(State(guard): State<Arc<Guard>>, request: Request, next: Next) -> Response {
    let refusal = guard.refusal(&request);
    let mut response = match refusal {
        Some(refusal) => refusal,
        None => next.run(request).await,
    };
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    response
}

/// The refusal of a request that two readers could understand differently, or that is too
/// large.
fn malformed(request: &Request) -> Option<Response> {
    let headers = request.headers();
    let reason = if headers.len() != headers.keys_len() {
        "a header is sent twice"
    } else if headers.keys().any(forwarding) {
        "a forwarding header is not accepted"
    } else if headers.contains_key(header::TRANSFER_ENCODING) {
        "send a body with a Content-Length, not a Transfer-Encoding"
    } else if names_a_header(headers) {
        "the Connection header may only say close or keep-alive"
    } else if !plain_target(request) {
        "the request target is not a plain path"
    } else if too_large(headers) {
        return Some(refused(
            StatusCode::PAYLOAD_TOO_LARGE,
            "the request body is too large",
        ));
    } else {
        return None;
    };
    Some(refused(StatusCode::BAD_REQUEST, reason))
}

fn forwarding(name: &HeaderName) -> bool {
    let name = name.as_str();
    name.starts_with("x-forwarded-") || ["forwarded", "via", "x-real-ip"].contains(&name)
}

/// Whether `Connection` says more than how to treat the connection; a header it names would be
/// removed after the checks and not reach the Gateway.
fn names_a_header(headers: &HeaderMap) -> bool {
    headers.get(header::CONNECTION).is_some_and(|value| {
        !value.to_str().is_ok_and(|options| {
            options.split(',').all(|option| {
                let option = option.trim();
                ["close", "keep-alive"]
                    .iter()
                    .any(|own| option.eq_ignore_ascii_case(own))
            })
        })
    })
}

/// Whether the target is a path, without a host, whose every segment means itself.
fn plain_target(request: &Request) -> bool {
    let path = request.uri().path();
    request.uri().authority().is_none()
        && path
            .strip_prefix('/')
            .is_some_and(|rest| rest.is_empty() || rest.split('/').all(plain_segment))
}

fn too_large(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|length| length.parse::<u64>().ok())
        .is_some_and(|length| usize::try_from(length).unwrap_or(usize::MAX) > MAX_BODY_BYTES)
}

fn origin_refused(path: &str) -> Response {
    if page(path) {
        (StatusCode::FORBIDDEN, REFUSED_PAGE).into_response()
    } else {
        problem(
            StatusCode::FORBIDDEN,
            (GATEWAY_PROBLEMS, "origin-refused", false),
            "the request is not from this server's own page",
        )
    }
}

/// An `invalid-request` problem.
pub(crate) fn refused(status: StatusCode, detail: &str) -> Response {
    problem(status, (GATEWAY_PROBLEMS, "invalid-request", false), detail)
}

/// An RFC 9457 problem of type `namespace` followed by `code`.
pub(crate) fn problem(
    status: StatusCode,
    (namespace, code, retryable): (&str, &str, bool),
    detail: &str,
) -> Response {
    let body = serde_json::json!({
        "type": format!("{namespace}{code}"),
        "status": status.as_u16(),
        "detail": detail,
        "code": code,
        "retryable": retryable,
    });
    let headers = [
        (header::CONTENT_TYPE, "application/problem+json"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    (status, headers, body.to_string()).into_response()
}
