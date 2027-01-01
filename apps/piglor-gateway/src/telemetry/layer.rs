//! The HTTP layer that counts and logs requests from the method, the matched
//! route template, the status and the problem code alone.

use std::time::Instant;

use axum::{
    extract::{MatchedPath, Request, State},
    http::{Method, StatusCode},
    middleware::Next,
    response::Response,
};
use ulid::Ulid;

use super::{
    metrics::{add, time_bucket, ReasonV1},
    sinks::LineV1,
};
use crate::{
    problem::{ProblemCodeV1, ProblemV1},
    Gateway,
};

const HEALTH: &str = "/health";
const OWNTRACKS: &str = "/v1/bridges/owntracks";
/// The route of a request no template matched.
const OTHER: &str = "other";

/// Every route template a line can name.
pub(crate) const ROUTES: &[&str] = &[
    "/",
    "/ledger",
    HEALTH,
    "/v1/ledger",
    OWNTRACKS,
    "/v1/ledger/predictions",
    "/v1/timelines",
    "/v1/timelines/{timeline_id}/events",
    "/v1/timelines/{timeline_id}/actions",
    "/v1/timelines/{timeline_id}/projection",
    "/v1/timelines/{timeline_id}/signals",
    "/v1/session",
    "/v1/authoring-context",
    "/v1/scenario-rooms",
    "/v1/scenario-rooms/{room_id}/revisions",
    "/v1/scenario-rooms/{room_id}/revisions/{revision}",
    "/v1/scenario-rooms/{room_id}/revisions/{revision}/documents/{name}",
    "/v1/me/consent-revocations",
    "/v1/me/erasures",
    "/v1/me/erasures/{erasure_id}",
    "/v1/me/exports",
    "/v1/me/exports/{export_id}",
    "/v1/me/exports/{export_id}/members/{member_index}",
    "/v1/preferences",
    "/v1/preferences/{preference_id}/revisions/{revision}",
    "/v1/option-specs",
    "/v1/option-specs/{option_spec_id}/revisions/{revision}",
    "/v1/decision-previews",
    "/v1/decision-previews/{preview_id}",
    "/v1/decision-previews/{preview_id}/actions",
    "/v1/decision-previews/{preview_id}/evidence",
    "/v1/decision-previews/{preview_id}/forks",
    "/v1/forks/{fork_id}",
    "/v1/decision-previews/{preview_id}/ensembles",
    "/v1/ensembles/{ensemble_id}",
    "/v1/ensembles/{ensemble_id}/result",
    "/v1/replays",
    "/v1/replays/{replay_id}",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum MethodV1 {
    Get,
    Post,
    Other,
}

impl MethodV1 {
    fn of(method: &Method) -> Self {
        if method == Method::GET {
            Self::Get
        } else if method == Method::POST {
            Self::Post
        } else {
            Self::Other
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Other => "other",
        }
    }
}

/// The labels of the time buckets as a line names them.
const TOOK: [&str; 8] = [
    "le_5ms", "le_10ms", "le_50ms", "le_100ms", "le_500ms", "le_1s", "le_5s", "more",
];

/// The fields of one request line.
pub(super) struct RequestLineV1 {
    method: MethodV1,
    route: &'static str,
    status: u16,
    code: Option<ProblemCodeV1>,
    took: usize,
    resource: Option<u64>,
}

impl RequestLineV1 {
    /// The line of the request numbered `req`.
    pub(super) fn text(&self, req: u64) -> String {
        let code = self.code.map_or("none", ProblemCodeV1::as_str);
        let res = self
            .resource
            .map_or_else(|| "none".to_owned(), |digest| format!("{digest:016x}"));
        format!(
            "piglor-gateway v=1 event=request req={req} method={} route={} status={} \
             code={code} took={} res={res}\n",
            self.method.name(),
            self.route,
            self.status,
            TOOK[self.took],
        )
    }
}

/// What is kept of a request while it is answered.
struct SeenV1 {
    method: MethodV1,
    route: &'static str,
    /// The first identifier in the path, named only by its keyed digest.
    id: Option<Ulid>,
    started: Instant,
}

impl SeenV1 {
    fn of(request: &Request) -> Self {
        let matched = request
            .extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str);
        let route = ROUTES.iter().find(|route| Some(**route) == matched);
        Self {
            method: MethodV1::of(request.method()),
            route: route.copied().unwrap_or(OTHER),
            id: request
                .uri()
                .path()
                .split('/')
                .find_map(|segment| Ulid::from_string(segment).ok()),
            started: Instant::now(),
        }
    }

    /// Count the answer and queue its line: every failed request and every
    /// successful POST but the `OwnTracks` one, and never the health check.
    fn record(&self, gateway: &Gateway, response: &Response) {
        let telemetry = &gateway.telemetry;
        let metrics = &telemetry.0.metrics;
        let took = time_bucket((telemetry.0.elapsed)(self.started));
        let status = response.status();
        let code = response
            .extensions()
            .get::<ProblemV1>()
            .map(ProblemV1::code);
        let post = self.method == MethodV1::Post;
        if post && status.is_success() {
            add(&metrics.admission[took]);
        }
        if post && code == Some(ProblemCodeV1::AppendConflict) {
            add(&metrics.append_conflicts);
        }
        if self.route == HEALTH {
            return;
        }
        if let Some(reason) = unavailable(gateway, status, code) {
            add(&metrics.unavailable[reason as usize]);
        }
        let failed = status.is_client_error() || status.is_server_error();
        if failed || (post && self.route != OWNTRACKS) {
            telemetry.send(LineV1::Request(RequestLineV1 {
                method: self.method,
                route: self.route,
                status: status.as_u16(),
                code,
                took,
                resource: self.id.map(|id| telemetry.resource(id)),
            }));
        }
    }
}

/// Why `gateway` answered `status` and `code` as unavailable, if it did: the
/// first reason that fits.
fn unavailable(
    gateway: &Gateway,
    status: StatusCode,
    code: Option<ProblemCodeV1>,
) -> Option<ReasonV1> {
    code.and_then(named_by)
        .or_else(|| shown_by(gateway, status))
}

/// The reason a problem code gives by itself.
const fn named_by(code: ProblemCodeV1) -> Option<ReasonV1> {
    match code {
        ProblemCodeV1::ErasureAdmissionsClosed => Some(ReasonV1::ErasuresClosed),
        ProblemCodeV1::ErasureRepeatRequired => Some(ReasonV1::ErasureRepeat),
        ProblemCodeV1::IncompatibleProfile => Some(ReasonV1::NotInstalled),
        _ => None,
    }
}

/// The reason the status of an answer shows.
fn shown_by(gateway: &Gateway, status: StatusCode) -> Option<ReasonV1> {
    match status {
        StatusCode::GATEWAY_TIMEOUT => Some(ReasonV1::TooLate),
        StatusCode::TOO_MANY_REQUESTS => Some(ReasonV1::Busy),
        StatusCode::SERVICE_UNAVAILABLE if gateway.is_ready() => Some(ReasonV1::Temporary),
        StatusCode::SERVICE_UNAVAILABLE => Some(ReasonV1::StoreDown),
        _ => None,
    }
}

/// Count and log the request `next` answers.
pub(crate) async fn observe(
    State(gateway): State<Gateway>,
    request: Request,
    next: Next,
) -> Response {
    let seen = SeenV1::of(&request);
    let response = next.run(request).await;
    seen.record(&gateway, &response);
    response
}
