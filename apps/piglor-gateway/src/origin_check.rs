//! The `Host` and `Origin` check of the loopback listener.
//!
//! A web page whose name is re-pointed at a loopback address reaches the listener under its own
//! name, so the listener answers only requests that address it by a loopback name or a name the
//! operator listed, before their body is read. It does not stop a program on the same computer:
//! loopback stays the Local trust boundary.

use crate::problem::{ProblemCodeV1, ProblemV1};
use axum::{
    extract::{Request, State},
    http::{header, uri::Authority, HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{collections::BTreeSet, net::Ipv6Addr, str::FromStr, sync::Arc};

/// The names every loopback listener answers to.
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// One more name the operator listed for the loopback listener.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ListedHostV1(String);

/// A listed name that no request could match.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("--allowed-host takes one host name without a port; write an IPv6 address in brackets")]
pub struct ListedHostErrorV1;

impl FromStr for ListedHostV1 {
    type Err = ListedHostErrorV1;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        is_host(value)
            .then(|| Self(canonical_host(value)))
            .ok_or(ListedHostErrorV1)
    }
}

/// Whether `value` is a host name or a bracketed IPv6 address.
///
/// A leading `-` is refused, so a flag given where the name is missing is not taken as one.
fn is_host(value: &str) -> bool {
    if value.starts_with('[') {
        ipv6_literal(value).is_some()
    } else {
        !value.is_empty()
            && !value.starts_with('-')
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte))
    }
}

/// The address of a bracketed IPv6 literal.
fn ipv6_literal(host: &str) -> Option<Ipv6Addr> {
    host.strip_prefix('[')?.strip_suffix(']')?.parse().ok()
}

/// `host` as it is compared: an IPv6 address in one spelling, any other host in lower case.
fn canonical_host(host: &str) -> String {
    ipv6_literal(host).map_or_else(
        || host.to_ascii_lowercase(),
        |address| format!("[{address}]"),
    )
}

/// Answer `403 origin-refused` to a request that does not address this listener.
pub(crate) async fn refuse_foreign_origin(
    State(listed): State<Arc<BTreeSet<ListedHostV1>>>,
    request: Request,
    next: Next,
) -> Response {
    if addresses_listener(request.uri().authority(), request.headers(), &listed) {
        next.run(request).await
    } else {
        ProblemV1::new(
            ProblemCodeV1::OriginRefused,
            StatusCode::FORBIDDEN,
            "the request's Host, Origin or target is not a name this listener answers to",
        )
        .into_response()
    }
}

/// Whether there is exactly one `Host`, and it, the authority of an absolute-form `target` and
/// every `Origin` name the listener.
fn addresses_listener(
    target: Option<&Authority>,
    headers: &HeaderMap,
    listed: &BTreeSet<ListedHostV1>,
) -> bool {
    let mut hosts = headers.get_all(header::HOST).iter();
    target.is_none_or(|authority| names_listener(authority.as_str(), listed))
        && hosts
            .next()
            .and_then(|host| host.to_str().ok())
            .is_some_and(|host| names_listener(host, listed))
        && hosts.next().is_none()
        && headers.get_all(header::ORIGIN).iter().all(|origin| {
            origin
                .to_str()
                .ok()
                .and_then(|origin| origin.split_once("://"))
                .is_some_and(|(_, authority)| names_listener(authority, listed))
        })
}

/// Whether the host of `authority` is a loopback or a listed name; the port is not compared.
fn names_listener(authority: &str, listed: &BTreeSet<ListedHostV1>) -> bool {
    host_name(authority)
        .map(canonical_host)
        .is_some_and(|name| {
            LOOPBACK_HOSTS.contains(&name.as_str()) || listed.contains(&ListedHostV1(name))
        })
}

/// The host of `host[:port]`, or `None` when what follows the host is not a port.
fn host_name(authority: &str) -> Option<&str> {
    let end = if authority.starts_with('[') {
        authority.find(']')? + 1
    } else {
        authority.find(':').unwrap_or(authority.len())
    };
    let (name, port) = authority.split_at(end);
    let is_port = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()));
    is_port.then_some(name)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::{router, router_for_addr, AppState, Gateway, LedgerWriteMode};
    use axum::{body::Body, http::HeaderValue, Router};
    use piglor_ledger::LedgerView;
    use pos_store::{memory::MemoryStore, open_store, StoreConfig};
    use std::io::{BufRead as _, BufReader, Write as _};
    use tower::ServiceExt as _;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn state(gateway: Gateway) -> AppState {
        AppState {
            gateway,
            ledger_view: LedgerView::default(),
            ledger_write: LedgerWriteMode::Disabled,
        }
    }

    fn memory_state() -> TestResult<AppState> {
        Ok(state(Gateway::new(open_store(StoreConfig::Memory)?)))
    }

    fn listed(names: &[&str]) -> TestResult<BTreeSet<ListedHostV1>> {
        Ok(names
            .iter()
            .map(|name| name.parse())
            .collect::<Result<_, _>>()?)
    }

    /// The status of `GET uri` carrying exactly `headers`.
    async fn status(
        app: &Router,
        uri: &str,
        headers: &[(header::HeaderName, &[u8])],
    ) -> TestResult<StatusCode> {
        let mut request = Request::builder().uri(uri);
        for (name, value) in headers {
            request = request.header(name, HeaderValue::from_bytes(value)?);
        }
        let response = app.clone().oneshot(request.body(Body::empty())?).await?;
        Ok(response.status())
    }

    #[tokio::test]
    async fn only_a_loopback_name_is_answered_and_the_port_is_not_compared() -> TestResult {
        let app = router(memory_state()?);
        for (host, expected) in [
            ("localhost", StatusCode::OK),
            ("LocalHost", StatusCode::OK),
            ("localhost:", StatusCode::OK),
            ("localhost:8080", StatusCode::OK),
            ("127.0.0.1", StatusCode::OK),
            ("127.0.0.1:65535", StatusCode::OK),
            ("[::1]", StatusCode::OK),
            ("[::1]:18080", StatusCode::OK),
            ("[0:0:0:0:0:0:0:1]", StatusCode::OK),
            ("[::2]", StatusCode::FORBIDDEN),
            ("rebound.example", StatusCode::FORBIDDEN),
            ("rebound.example:8080", StatusCode::FORBIDDEN),
            ("localhost.rebound.example", StatusCode::FORBIDDEN),
            ("user@localhost", StatusCode::FORBIDDEN),
            ("localhost:8080.rebound.example", StatusCode::FORBIDDEN),
            ("[::1]rebound", StatusCode::FORBIDDEN),
            ("[::1", StatusCode::FORBIDDEN),
            ("::1", StatusCode::FORBIDDEN),
            ("127.0.0.2", StatusCode::FORBIDDEN),
            ("", StatusCode::FORBIDDEN),
        ] {
            let headers = [(header::HOST, host.as_bytes())];
            assert_eq!(
                status(&app, "/v1/ledger", &headers).await?,
                expected,
                "{host}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_request_needs_exactly_one_readable_host() -> TestResult {
        let app = router(memory_state()?);
        let loopback: (header::HeaderName, &[u8]) = (header::HOST, b"localhost");
        for headers in [
            &[][..],
            &[(header::HOST, &b"\xff"[..])],
            &[loopback.clone(), loopback.clone()],
        ] {
            assert_eq!(
                status(&app, "/v1/ledger", headers).await?,
                StatusCode::FORBIDDEN,
                "{headers:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_host_of_an_absolute_request_target_passes_the_same_list() -> TestResult {
        let app = router(memory_state()?);
        for (uri, host, expected) in [
            (
                "http://localhost:8080/v1/ledger",
                "localhost",
                StatusCode::OK,
            ),
            ("http://[::1]/v1/ledger", "127.0.0.1", StatusCode::OK),
            (
                "http://rebound.example/v1/ledger",
                "localhost",
                StatusCode::FORBIDDEN,
            ),
            (
                "http://user@localhost/v1/ledger",
                "localhost",
                StatusCode::FORBIDDEN,
            ),
            (
                "http://localhost/v1/ledger",
                "rebound.example",
                StatusCode::FORBIDDEN,
            ),
        ] {
            let headers = [(header::HOST, host.as_bytes())];
            assert_eq!(status(&app, uri, &headers).await?, expected, "{uri} {host}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_origin_passes_the_same_list_and_none_is_served() -> TestResult {
        let app = router(memory_state()?);
        let loopback: (header::HeaderName, &[u8]) = (header::HOST, b"localhost:8080");
        assert_eq!(
            status(&app, "/v1/ledger", std::slice::from_ref(&loopback)).await?,
            StatusCode::OK
        );
        for (origin, expected) in [
            (&b"http://localhost:3000"[..], StatusCode::OK),
            (b"https://127.0.0.1", StatusCode::OK),
            (b"http://[::1]:8080", StatusCode::OK),
            (b"http://rebound.example", StatusCode::FORBIDDEN),
            (b"http://rebound.example:8080", StatusCode::FORBIDDEN),
            (b"null", StatusCode::FORBIDDEN),
            (b"localhost", StatusCode::FORBIDDEN),
            (b"http://localhost/path", StatusCode::FORBIDDEN),
            (b"\xff", StatusCode::FORBIDDEN),
        ] {
            let headers = [loopback.clone(), (header::ORIGIN, origin)];
            assert_eq!(
                status(&app, "/v1/ledger", &headers).await?,
                expected,
                "{origin:?}"
            );
        }
        let one_foreign = [
            loopback,
            (header::ORIGIN, &b"http://localhost"[..]),
            (header::ORIGIN, b"http://rebound.example"),
        ];
        assert_eq!(
            status(&app, "/v1/ledger", &one_foreign).await?,
            StatusCode::FORBIDDEN
        );
        // A loopback origin does not excuse a foreign host.
        let foreign_host = [
            (header::HOST, &b"rebound.example"[..]),
            (header::ORIGIN, b"http://localhost"),
        ];
        assert_eq!(
            status(&app, "/v1/ledger", &foreign_host).await?,
            StatusCode::FORBIDDEN
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_listed_name_is_answered_on_every_loopback_router() -> TestResult {
        let names = listed(&["Town.LAN", "[fd00::1]"])?;
        let loopback = "127.0.0.1:0".parse()?;
        let plain = router_for_addr(loopback, memory_state()?, &names);
        let bridged = router_for_addr(
            loopback,
            state(Gateway::new_with_owntracks_ingress_for_test(
                MemoryStore::new(),
                [0; 32],
            )),
            &names,
        );
        for app in [&plain, &bridged] {
            for headers in [
                &[(header::HOST, &b"town.lan:9000"[..])][..],
                &[(header::HOST, b"TOWN.lan")],
                &[(header::HOST, b"[fd00::1]:8080")],
                &[
                    (header::HOST, b"localhost"),
                    (header::ORIGIN, b"https://town.lan"),
                ],
            ] {
                assert_eq!(
                    status(app, "/v1/ledger", headers).await?,
                    StatusCode::OK,
                    "{headers:?}"
                );
            }
            let unlisted = [(header::HOST, &b"other.lan"[..])];
            assert_eq!(
                status(app, "/v1/ledger", &unlisted).await?,
                StatusCode::FORBIDDEN
            );
        }
        let unconfigured = router(memory_state()?);
        let headers = [(header::HOST, &b"town.lan"[..])];
        assert_eq!(
            status(&unconfigured, "/v1/ledger", &headers).await?,
            StatusCode::FORBIDDEN
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_listed_ipv6_address_matches_in_any_spelling() -> TestResult {
        for (name, spellings) in [
            ("[fd00:0:0::1]", ["[fd00::1]:8080", "[FD00:0:0:0:0:0:0:1]"]),
            ("[fd00::1]", ["[fd00:0:0::1]", "[fd00::0001]:80"]),
            (
                "[::ffff:10.0.0.1]",
                ["[::ffff:a00:1]:8080", "[::ffff:10.0.0.1]"],
            ),
            (
                "[::ffff:a00:1]",
                ["[::ffff:10.0.0.1]:8080", "[::FFFF:A00:1]"],
            ),
        ] {
            let names = listed(&[name])?;
            let app = router_for_addr("127.0.0.1:0".parse()?, memory_state()?, &names);
            for host in spellings {
                let headers = [(header::HOST, host.as_bytes())];
                assert_eq!(
                    status(&app, "/v1/ledger", &headers).await?,
                    StatusCode::OK,
                    "{name} {host}"
                );
            }
            // Neither another address nor the IPv4 address a mapped literal carries.
            for host in ["[fd00::2]", "10.0.0.1"] {
                let headers = [(header::HOST, host.as_bytes())];
                assert_eq!(
                    status(&app, "/v1/ledger", &headers).await?,
                    StatusCode::FORBIDDEN,
                    "{name} {host}"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_refusal_is_the_origin_refused_problem_of_the_route() -> TestResult {
        let app = router(memory_state()?);
        for (method, uri, instance) in [
            ("POST", "/v1/timelines", "/v1/timelines"),
            (
                "GET",
                "/v1/timelines/private/events",
                "/v1/timelines/{timeline_id}/events",
            ),
            ("DELETE", "/v1/timelines", "/v1/timelines"),
            ("GET", "/v1/nowhere", "/v1/nowhere"),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::HOST, "rebound.example")
                .body(Body::empty())?;
            let response = app.clone().oneshot(request).await?;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {uri}");
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "application/problem+json"
            );
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            let body = axum::body::to_bytes(response.into_body(), 4_096).await?;
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body)?,
                serde_json::json!({
                    "type": "urn:pigloros:gateway:v1:problem:origin-refused",
                    "title": "Origin refused",
                    "status": 403,
                    "detail": "the request's Host, Origin or target is not a name this listener answers to",
                    "instance": instance,
                    "code": "origin-refused",
                    "schema_id": "urn:pigloros:gateway:v1:schema:problem",
                    "retryable": false,
                })
            );
        }
        Ok(())
    }

    /// The status line the server at `addr` sends for a request that announces a body and
    /// waits to be asked for it.
    fn first_answer(addr: std::net::SocketAddr, host: &str) -> std::io::Result<String> {
        let mut stream = std::net::TcpStream::connect(addr)?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
        write!(
            stream,
            "POST /v1/timelines HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
             Content-Length: 16\r\nExpect: 100-continue\r\n\r\n"
        )?;
        let mut status_line = String::new();
        BufReader::new(stream).read_line(&mut status_line)?;
        Ok(status_line)
    }

    #[tokio::test]
    async fn a_refused_request_is_answered_without_asking_for_its_body() -> TestResult {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let app = router(memory_state()?);
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let (refused, admitted) = tokio::task::spawn_blocking(move || {
            first_answer(addr, "rebound.example").and_then(|refused| {
                first_answer(addr, "localhost:8080").map(|admitted| (refused, admitted))
            })
        })
        .await??;
        assert_eq!(refused, "HTTP/1.1 403 Forbidden\r\n");
        assert_eq!(admitted, "HTTP/1.1 100 Continue\r\n");
        server.abort();
        Ok(())
    }

    #[test]
    fn a_listed_name_is_one_host_without_a_port() -> TestResult {
        assert_eq!(
            "Town.LAN".parse::<ListedHostV1>()?,
            "town.lan".parse::<ListedHostV1>()?
        );
        assert_eq!(
            listed(&["town.lan", "town_1-a.", "10.0.0.7", "[fd00::1]"])?.len(),
            4
        );
        for name in [
            "",
            "town.lan:8080",
            "http://town.lan",
            "town.lan/",
            "town.lan ",
            "*",
            "b\u{fc}cher.lan",
            "-town.lan",
            "--require-local-erasure",
            "--require-local-fork-authority",
            "--owner-store",
            "fd00::1",
            "[fd00::1]:80",
            "[fd00::1",
            "[]",
            "[town.lan]",
        ] {
            assert_eq!(
                name.parse::<ListedHostV1>(),
                Err(ListedHostErrorV1),
                "{name}"
            );
        }
        assert_eq!(
            ListedHostErrorV1.to_string(),
            "--allowed-host takes one host name without a port; write an IPv6 address in brackets"
        );
        Ok(())
    }
}
