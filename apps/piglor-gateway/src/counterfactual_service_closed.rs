//! The inert counterfactual service of a build without the counterfactual executor.

use std::{
    error::Error,
    fmt,
    future::{ready, Ready},
};

use pos_core::TimelineId;

use crate::{
    local_erasure_composition::LocalErasureStartV1, mode_profile::GatewayModeBindingV1, Gateway,
    GatewayAuthorization,
};

/// The Gateway keeps no counterfactual state here.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CounterfactualStateV1;

impl CounterfactualStateV1 {
    /// No counterfactual Timeline exists here.
    pub(crate) const fn hides(&self, _: TimelineId, _: Option<&GatewayAuthorization>) -> bool {
        false
    }
}

/// Never built: there is no rebuild to fail.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CounterfactualStartErrorV1 {}

impl fmt::Display for CounterfactualStartErrorV1 {
    fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {}
    }
}

impl Error for CounterfactualStartErrorV1 {}

/// The inert worker.
pub struct CounterfactualWorkerTaskV1;

impl CounterfactualWorkerTaskV1 {
    /// Nothing to stop; ready at once.
    pub fn stop(self) -> Ready<()> {
        ready(())
    }
}

/// Start nothing; ready at once.
///
/// # Errors
/// None: the error has no value.
pub fn start_counterfactual_worker(
    _: &Gateway,
    _: &LocalErasureStartV1,
    _: &GatewayModeBindingV1,
) -> Ready<Result<CounterfactualWorkerTaskV1, CounterfactualStartErrorV1>> {
    ready(Ok(CounterfactualWorkerTaskV1))
}
