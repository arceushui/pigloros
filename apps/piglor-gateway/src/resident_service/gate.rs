//! The routes of a Gateway that has to repeat an erasure.

use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse as _, Response};
use axum::Router;

use crate::local_erasure_composition::LocalErasureTriggerV1;
use crate::problem::{ProblemCodeV1, ProblemV1};
use crate::Gateway;

/// Whether the Gateway is closed because an erasure has to be repeated.
#[derive(Clone)]
pub(crate) struct RepeatGateV1(Arc<OnceLock<LocalErasureTriggerV1>>);

impl RepeatGateV1 {
    pub(crate) fn closed(&self) -> bool {
        self.0
            .get()
            .and_then(LocalErasureTriggerV1::resident_keys)
            .is_some_and(|keys| keys.repeating.load(Ordering::Acquire))
    }
}

impl Gateway {
    pub(crate) fn repeat_gate(&self) -> RepeatGateV1 {
        RepeatGateV1(Arc::clone(&self.local_erasure_wake))
    }
}

/// Answer `503 erasure-repeat-required` on every route but health and the
/// erasure routes while an erasure has to be repeated.
pub(crate) fn close_while_repeating<S: Clone + Send + Sync + 'static>(
    routes: Router<S>,
    gateway: &Gateway,
) -> Router<S> {
    routes.layer(middleware::from_fn_with_state(
        gateway.repeat_gate(),
        refuse_while_repeating,
    ))
}

async fn refuse_while_repeating(
    State(gate): State<RepeatGateV1>,
    request: Request,
    next: Next,
) -> Response {
    if gate.closed() && !open_while_repeating(request.uri().path()) {
        return ProblemV1::new(
            ProblemCodeV1::ErasureRepeatRequired,
            StatusCode::SERVICE_UNAVAILABLE,
            "an erasure has to be repeated before this Gateway serves again",
        )
        .into_response();
    }
    next.run(request).await
}

/// Health and the two erasure routes, on which the erasure is repeated.
pub(super) fn open_while_repeating(path: &str) -> bool {
    matches!(path, "/health" | "/v1/me/erasures") || path.starts_with("/v1/me/erasures/")
}
